// server.js — DynamoDB + S3 backend + Azure OIDC (Authorization Code Flow)
// Updated: short-lived access token + HttpOnly refresh cookie + backend-only userPolicies mapping

require('dotenv').config();
const express = require('express');
const { getUserPolicyByEmail } = require('./userPolicies');
const cors = require('cors');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const jwksClient = require('jwks-rsa');
const cookieParser = require('cookie-parser');

const { DynamoDBClient, ListTablesCommand } = require('@aws-sdk/client-dynamodb');
const { DynamoDBDocumentClient, ScanCommand } = require('@aws-sdk/lib-dynamodb');
const { S3Client, GetObjectCommand, HeadObjectCommand } = require('@aws-sdk/client-s3');
const { getSignedUrl } = require('@aws-sdk/s3-request-presigner');

const fetch = global.fetch || require('node-fetch');

const app = express();

// ---------- CONFIG ----------
const PORT = process.env.PORT || 4000;
const REGION = process.env.AWS_REGION || 'me-central-1';
const DEFAULT_TABLE = process.env.DYNAMO_TABLE || 'InvoiceRealPayer';
const INVOICE_BUCKET = process.env.INVOICE_BUCKET || 'invoice-pending-bucket-419988823002-me-central-1-billing-trail';

const AZURE_TENANT_ID = process.env.AZURE_TENANT_ID || '';
const AZURE_CLIENT_ID = process.env.AZURE_CLIENT_ID || '';
const AZURE_CLIENT_SECRET = process.env.AZURE_CLIENT_SECRET || '';
const REDIRECT_URI = process.env.REDIRECT_URI || 'http://localhost:5173/auth-callback';

const APP_JWT_SECRET = process.env.APP_JWT_SECRET || 'change_this_to_a_strong_secret';
const REFRESH_JWT_SECRET = process.env.REFRESH_JWT_SECRET || 'change_this_to_a_different_strong_secret';

const DEV_AUTH = process.env.DEV_AUTH === 'true';
const DEV_ACCESS_TOKEN = 'dev-access-token';
const DEV_ID_TOKEN = 'dev-id-token';
// Make DEV_USER an admin by default so dev flow isn't accidentally restricted
const DEV_USER = { sub: 'dev-user', email: 'dev@local', name: 'Dev User', role: 'admin', allowedAccounts: null };

const ACCESS_TOKEN_MINUTES = parseInt(process.env.ACCESS_TOKEN_MINUTES || '5', 10);
const REFRESH_TOKEN_DAYS = parseInt(process.env.REFRESH_TOKEN_DAYS || '30', 10);

const FRONTEND_ORIGIN = process.env.FRONTEND_ORIGIN || 'http://localhost:5173';
const FORCE_HTTPS = process.env.FORCE_HTTPS === 'true';

if (process.env.NODE_ENV === 'production') {
  if (!process.env.APP_JWT_SECRET || APP_JWT_SECRET === 'change_this_to_a_strong_secret') {
    console.error('ERROR: APP_JWT_SECRET must be set to a strong value in production.');
    process.exit(1);
  }
  if (!process.env.REFRESH_JWT_SECRET || REFRESH_JWT_SECRET === 'change_this_to_a_different_strong_secret') {
    console.error('ERROR: REFRESH_JWT_SECRET must be set to a strong value in production.');
    process.exit(1);
  }
}

// ---------- Express middleware ----------
app.use(cors({ origin: FRONTEND_ORIGIN, credentials: true }));
app.use(cookieParser());
app.use(express.json());

// ---------- AWS clients ----------
const ddbClient = new DynamoDBClient({ region: REGION });
const ddbDoc = DynamoDBDocumentClient.from ? DynamoDBDocumentClient.from(ddbClient) : require('@aws-sdk/lib-dynamodb').DynamoDBDocumentClient.from(ddbClient);

// ---------- Azure OIDC metadata / JWKS ----------
const azureIssuer = AZURE_TENANT_ID ? `https://login.microsoftonline.com/${AZURE_TENANT_ID}/v2.0` : '';
const openidConfigUrl = azureIssuer ? `${azureIssuer}/.well-known/openid-configuration` : null;

let azureConfig = null;
let jwks = null;

async function loadAzureConfig() {
  if (!openidConfigUrl) return;
  try {
    const res = await fetch(openidConfigUrl);
    if (!res.ok) throw new Error(`openid-configuration fetch failed ${res.status}`);
    azureConfig = await res.json();
    if (azureConfig && azureConfig.jwks_uri) {
      jwks = jwksClient({
        jwksUri: azureConfig.jwks_uri,
        cache: true,
        cacheMaxEntries: 5,
        cacheMaxAge: 10 * 60 * 1000
      });
    }
    console.log('[OIDC] Loaded Azure OpenID config.');
  } catch (e) {
    console.warn('[OIDC] Failed to load Azure OpenID config:', e.message || e);
  }
}
loadAzureConfig();

function getKey(header, callback) {
  if (!jwks) return callback(new Error('JWKS client not initialized'));
  jwks.getSigningKey(header.kid, function (err, key) {
    if (err) return callback(err);
    const signingKey = key.getPublicKey();
    callback(null, signingKey);
  });
}

// ---------- in-memory one-time code store ----------
// ---------- in-memory one-time code store (fixed) ----------
const oneTimeCodeStore = new Map();
const MAX_TIMEOUT_MS = 2147483647; // Node safe limit (~24.8 days)

function safeScheduleDelete(map, key, delayMs) {
  if (delayMs <= 0) {
    map.delete(key);
    return;
  }
  if (delayMs <= MAX_TIMEOUT_MS) {
    setTimeout(() => map.delete(key), delayMs);
  }
  // If delay is too long, periodic sweeper will handle cleanup
}

function storeOneTime(code, payload, ttlSeconds = 60) {
  const expiresAt = Date.now() + ttlSeconds * 1000;
  oneTimeCodeStore.set(code, { payload, expiresAt });
  safeScheduleDelete(oneTimeCodeStore, code, ttlSeconds * 1000 + 2000);
}

function takeOneTime(code) {
  const rec = oneTimeCodeStore.get(code);
  if (!rec) return null;
  oneTimeCodeStore.delete(code);
  if (rec.expiresAt < Date.now()) return null;
  return rec.payload;
}


// ---------- in-memory refresh-token store (jti -> user payload, expires) ----------
// ---------- in-memory refresh-token store (fixed) ----------
const refreshStore = new Map();

function storeRefresh(jti, user, ttlSeconds = REFRESH_TOKEN_DAYS * 24 * 3600) {
  const expiresAt = Date.now() + ttlSeconds * 1000;
  refreshStore.set(jti, { user, expiresAt });
  safeScheduleDelete(refreshStore, jti, ttlSeconds * 1000 + 2000);
}

function getRefresh(jti) {
  const rec = refreshStore.get(jti);
  if (!rec) return null;
  if (rec.expiresAt < Date.now()) {
    refreshStore.delete(jti);
    return null;
  }
  return rec.user;
}

function deleteRefresh(jti) {
  refreshStore.delete(jti);
}

// Periodic sweeper (cleans up long-expired tokens every 10 minutes)
setInterval(() => {
  const now = Date.now();

  for (const [k, v] of oneTimeCodeStore.entries()) {
    if (!v || v.expiresAt < now) oneTimeCodeStore.delete(k);
  }

  for (const [k, v] of refreshStore.entries()) {
    if (!v || v.expiresAt < now) refreshStore.delete(k);
  }
}, 10 * 60 * 1000); // 10 minutes


// ---------- helpers: sign tokens ----------
function signAccessToken(payload) {
  return jwt.sign(payload, APP_JWT_SECRET, { expiresIn: `${ACCESS_TOKEN_MINUTES}m` });
}
function signIdTokenApp(payload) {
  return jwt.sign(payload, APP_JWT_SECRET, { expiresIn: `${ACCESS_TOKEN_MINUTES}m` });
}
function signRefreshToken(jti, sub) {
  return jwt.sign({ jti, sub }, REFRESH_JWT_SECRET, { expiresIn: `${REFRESH_TOKEN_DAYS}d` });
}

// ---------- Auth middleware ----------
function ensureAuth(req, res, next) {
  try {
    const authHeader = req.headers.authorization || req.query.authorization || req.body.authorization;
    if ((!authHeader || !authHeader.startsWith('Bearer ')) && DEV_AUTH && process.env.NODE_ENV !== 'production') {
      req.user = DEV_USER;
      return next();
    }
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ error: 'Missing Authorization Bearer token' });
    }
    const token = authHeader.split(' ')[1];
    if (DEV_AUTH && process.env.NODE_ENV !== 'production' && token === DEV_ACCESS_TOKEN) { req.user = DEV_USER; return next(); }
    jwt.verify(token, APP_JWT_SECRET, (err, decoded) => {
      if (err) {
        return res.status(401).json({ error: 'Token verification failed', details: err.message });
      }
      req.user = decoded;
      next();
    });
  } catch (e) {
    console.error('ensureAuth error', e);
    return res.status(500).json({ error: 'auth middleware error' });
  }
}

// ---------- OIDC (Azure) auth endpoints ----------
app.get('/auth/start', (req, res) => {
  if (DEV_AUTH && process.env.NODE_ENV !== 'production') {
    const code = 'dev-code';
    const payload = { tokens: { access_token: DEV_ACCESS_TOKEN, id_token: DEV_ID_TOKEN, token_type: 'Bearer', expires_in: 3600 }, user: DEV_USER };
    storeOneTime(code, payload, 60);
    return res.redirect(`${REDIRECT_URI}?code=${encodeURIComponent(code)}`);
  }

  if (!AZURE_CLIENT_ID || !azureConfig || !azureConfig.authorization_endpoint) {
    return res.status(500).send('OIDC not configured on server (missing AZURE_CLIENT_ID or discovery).');
  }

  const state = crypto.randomBytes(12).toString('hex');
  const scope = encodeURIComponent('openid profile email');
  const redirect = encodeURIComponent(REDIRECT_URI);
  const url = `${azureConfig.authorization_endpoint}?client_id=${encodeURIComponent(AZURE_CLIENT_ID)}&response_type=code&redirect_uri=${redirect}&scope=${scope}&response_mode=query&state=${state}`;

  res.redirect(url);
});

app.post('/auth/callback', async (req, res) => {
  try {
    const code = req.body.code || req.query.code;
    if (!code) return res.status(400).json({ error: 'code is required' });

    const rec = takeOneTime(code);
    if (rec) {
      const user = rec.user || rec.payload || rec.tokens && rec.tokens.user || rec.user;
      const normUser = user && user.sub ? user : (rec.user || DEV_USER);

      // enrich with backend policy
      const emailLower = (normUser.email || '').toLowerCase();
      const policy = getUserPolicyByEmail(emailLower);

      const accessPayload = {
        sub: normUser.sub,
        email: normUser.email,
        name: normUser.name,
        role: policy.role,
        allowedAccounts: policy.allowedAccounts
      };

      const access_token = signAccessToken(accessPayload);
      const id_token_app = signIdTokenApp(accessPayload);
      const jti = crypto.randomBytes(16).toString('hex');
      const refresh_token = signRefreshToken(jti, normUser.sub);

      storeRefresh(jti, { sub: normUser.sub, email: normUser.email, name: normUser.name, role: policy.role, allowedAccounts: policy.allowedAccounts });

      res.cookie('refresh_token', refresh_token, {
        httpOnly: true,
        secure: (process.env.NODE_ENV === 'production') || FORCE_HTTPS,
        sameSite: 'Strict',
        expires: new Date(Date.now() + REFRESH_TOKEN_DAYS * 24 * 3600 * 1000)
      });

      return res.json({
        tokens: { access_token, id_token: id_token_app, token_type: 'Bearer', expires_in: ACCESS_TOKEN_MINUTES * 60 },
        user: { sub: normUser.sub, email: normUser.email, name: normUser.name, role: policy.role, allowedAccounts: policy.allowedAccounts }
      });
    }

    if (!azureConfig || !azureConfig.token_endpoint) return res.status(500).json({ error: 'OIDC discovery not ready' });
    if (!AZURE_CLIENT_ID || !AZURE_CLIENT_SECRET) return res.status(500).json({ error: 'Azure client credentials not configured' });

    const params = new URLSearchParams();
    params.append('client_id', AZURE_CLIENT_ID);
    params.append('client_secret', AZURE_CLIENT_SECRET);
    params.append('grant_type', 'authorization_code');
    params.append('code', code);
    params.append('redirect_uri', REDIRECT_URI);

    const tokenResp = await fetch(azureConfig.token_endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: params.toString()
    });

    if (!tokenResp.ok) {
      const text = await tokenResp.text();
      console.error('Azure token endpoint error', tokenResp.status, text);
      return res.status(502).json({ error: 'token exchange failed', details: text });
    }

    const tokens = await tokenResp.json();
    const idToken = tokens.id_token;
    if (!idToken) return res.status(500).json({ error: 'no id_token returned' });

    jwt.verify(idToken, getKey, {
      issuer: azureConfig.issuer || azureIssuer,
      audience: AZURE_CLIENT_ID,
      algorithms: ['RS256']
    }, async (err, decoded) => {
      if (err) {
        console.error('id_token verification failed', err);
        return res.status(401).json({ error: 'id_token verification failed', details: err.message });
      }

      const user = {
        sub: decoded.sub,
        email: decoded.email || decoded.preferred_username || null,
        name: decoded.name || decoded.preferred_username || decoded.unique_name || null
      };

      const emailLower = (user.email || '').toLowerCase();
      const policy = getUserPolicyByEmail(emailLower);

      const accessPayload = {
        sub: user.sub,
        email: user.email,
        name: user.name,
        role: policy.role,
        allowedAccounts: policy.allowedAccounts
      };
      const access_token = signAccessToken(accessPayload);
      const id_token_app = signIdTokenApp(accessPayload);
      const jti = crypto.randomBytes(16).toString('hex');
      const refresh_token = signRefreshToken(jti, user.sub);

      storeRefresh(jti, { sub: user.sub, email: user.email, name: user.name, role: policy.role, allowedAccounts: policy.allowedAccounts });

      res.cookie('refresh_token', refresh_token, {
        httpOnly: true,
        secure: (process.env.NODE_ENV === 'production') || FORCE_HTTPS,
        sameSite: 'Strict',
        expires: new Date(Date.now() + REFRESH_TOKEN_DAYS * 24 * 3600 * 1000)
      });

      return res.json({
        tokens: { access_token, id_token: id_token_app, token_type: 'Bearer', expires_in: ACCESS_TOKEN_MINUTES * 60 },
        user: { sub: user.sub, email: user.email, name: user.name, role: policy.role, allowedAccounts: policy.allowedAccounts }
      });
    });
  } catch (e) {
    console.error('auth callback error', e);
    return res.status(500).json({ error: e.message || 'callback failed' });
  }
});

// Refresh endpoint
app.post('/auth/refresh', async (req, res) => {
  try {
    const rt = req.cookies.refresh_token;
    if (!rt) return res.status(401).json({ error: 'no_refresh' });
    let parsed;
    try {
      parsed = jwt.verify(rt, REFRESH_JWT_SECRET);
    } catch (e) {
      return res.status(401).json({ error: 'invalid_refresh' });
    }
    const jti = parsed.jti;
    const storedUser = getRefresh(jti);
    if (!storedUser) return res.status(401).json({ error: 'revoked_refresh' });

    const newJti = crypto.randomBytes(16).toString('hex');
    const newRefresh = signRefreshToken(newJti, storedUser.sub);

    const newAccess = signAccessToken({
      sub: storedUser.sub,
      email: storedUser.email,
      name: storedUser.name,
      role: storedUser.role || 'user',
      allowedAccounts: storedUser.allowedAccounts || []
    });

    storeRefresh(newJti, storedUser);
    deleteRefresh(jti);

    res.cookie('refresh_token', newRefresh, {
      httpOnly: true,
      secure: (process.env.NODE_ENV === 'production') || FORCE_HTTPS,
      sameSite: 'Strict',
      expires: new Date(Date.now() + REFRESH_TOKEN_DAYS * 24 * 3600 * 1000)
    });

    return res.json({ access_token: newAccess, expires_in: ACCESS_TOKEN_MINUTES * 60 });
  } catch (e) {
    console.error('refresh error', e);
    return res.status(500).json({ error: 'refresh_failed' });
  }
});

app.post('/auth/logout', async (req, res) => {
  try {
    const rt = req.cookies.refresh_token;
    if (rt) {
      try {
        const parsed = jwt.verify(rt, REFRESH_JWT_SECRET);
        await deleteRefresh(parsed.jti);
      } catch (e) { /* ignore */ }
    }
    res.clearCookie('refresh_token');
    return res.json({ ok: true });
  } catch (e) {
    console.error('logout error', e);
    return res.status(500).json({ error: 'logout_failed' });
  }
});

// ---------- DynamoDB / S3 routes (protected) ----------
app.get('/items', ensureAuth, async (req, res) => {
  try {
    const table = req.query.table || DEFAULT_TABLE;
    const limit = parseInt(req.query.limit || '100', 10);
    const out = await ddbDoc.send(new ScanCommand({ TableName: table, Limit: limit }));
    let items = out.Items || [];

    // --- Normalize: always provide account_id from realpayer or fallbacks ---
    items = items.map(it => {
      const acctRaw =
        it.realpayer !== undefined && it.realpayer !== null ? it.realpayer
        : it.account_id !== undefined && it.account_id !== null ? it.account_id
        : it.account_name !== undefined && it.account_name !== null ? it.account_name
        : it.account_number !== undefined && it.account_number !== null ? it.account_number
        : '';
      const account_id = String(acctRaw).trim();
      return { ...it, account_id };
    });

    // Apply row-level filter based on req.user.role / req.user.allowedAccounts
    const u = req.user || {};
    if (u.role !== 'admin') {
      let allowed = null;
      if (Array.isArray(u.allowedAccounts)) {
        allowed = new Set(
          u.allowedAccounts.map(a =>
            (a === null || a === undefined) ? '' : String(a).trim()
          )
        );
      }

      try {
        if (process.env.NODE_ENV !== 'production') {
          console.log('[ITEMS] user policy', { email: u.email, role: u.role, allowedAccounts: u.allowedAccounts });
          console.log('[ITEMS] total items fetched from Dynamo:', items.length);
          const sample = items.slice(0, 5).map(it => ({
            invoice_id: it.invoice_id,
            realpayer: it.realpayer,
            account_id: it.account_id,
            account_name: it.account_name,
            account_number: it.account_number,
            keys: Object.keys(it).slice(0, 12)
          }));
          console.log('[ITEMS] sample rows:', JSON.stringify(sample, null, 2));
        }
      } catch (e) {
        /* ignore logging errors */
      }

      if (allowed === null) {
        console.warn('[ITEMS] allowedAccounts is null for non-admin user — treating as empty list (no rows).');
        items = [];
      } else if (allowed.size === 0) {
        items = [];
      } else {
        items = items.filter(it => {
          const candidates = [
            it.realpayer,
            it.account_id,
            it.account_name,
            it.account_number,
            it.account,
            it.vendor_account
          ];

          for (let c of candidates) {
            if (c === undefined || c === null) continue;
            const s = String(c).trim();
            if (allowed.has(s)) return true;
            if (!isNaN(s) && allowed.has(String(Number(s)))) return true;
          }

          if (it.invoice_id) {
            const inv = String(it.invoice_id);
            for (const a of Array.from(allowed)) {
              if (a && inv.includes(a)) return true;
            }
          }
          return false;
        });
      }
    }

    // --- NEW: compute lastUpdated from unpaid rows ---
    function parsePossibleDate(val) {
      if (val === null || val === undefined) return null;
      if (typeof val === 'number') return val > 1e12 ? new Date(val) : new Date(val * 1000);
      const s = String(val).trim();
      if (!s) return null;
      if (/^\d+$/.test(s)) {
        const n = Number(s);
        return n > 1e12 ? new Date(n) : new Date(n * 1000);
      }
      const d = Date.parse(s);
      return isNaN(d) ? null : new Date(d);
    }

    let lastUpdated = null;
    try {
      const unpaidRows = items.filter(it => (it.payment_status ?? '').toString().toLowerCase() === 'unpaid');
      if (unpaidRows.length > 0) {
        const candidates = unpaidRows.map(it =>
          it.lastupdated ?? it.last_updated ?? it.lastUpdate ?? it.updated_at ?? it.updatedAt ?? null
        );
        const dates = candidates.map(parsePossibleDate).filter(Boolean);
        if (dates.length > 0) {
          lastUpdated = new Date(Math.max(...dates.map(d => d.getTime())));
        } else {
          const firstNonEmpty = candidates.find(c => c && String(c).trim() !== '');
          if (firstNonEmpty) lastUpdated = firstNonEmpty;
        }
      }
    } catch (e) {
      console.warn('Could not compute lastUpdated:', e);
    }
    const lastUpdatedValue = lastUpdated instanceof Date ? lastUpdated.toISOString() : (lastUpdated || null);

    // --- respond with items + lastUpdated ---
    return res.json({ table, count: items.length, items, lastUpdated: lastUpdatedValue });
  } catch (e) {
    console.error('Scan error:', e);
    return res.status(500).json({ error: e.message || 'scan failed' });
  }
});



// Resolve S3 key candidates
async function resolveExistingKey(s3Client, rawKey) {
  if (!rawKey) return { foundKey: null, tried: [] };
  const orig = String(rawKey).trim();
  let base = orig.replace(/^\/+/, '');
  base = base.replace(/^Invoices\//i, '');
  base = base.replace(/^Invoice_/i, '');
  base = base.replace(/^invoice_/i, '');
  base = base.replace(/\.pdf$/i, '');
  const cleanedOrig = orig.replace(/^\/+/, '');
  const candidateOrder = [
    cleanedOrig,
    `${cleanedOrig}.pdf`,
    `Invoices/${cleanedOrig}`,
    `Invoices/${cleanedOrig}.pdf`,
    `Invoice_${cleanedOrig}.pdf`,
    `Invoices/Invoice_${cleanedOrig}.pdf`,
    base,
    `${base}.pdf`,
    `Invoice_${base}.pdf`,
    `Invoices/Invoice_${base}.pdf`,
    `Invoices/${base}`,
    `Invoices/${base}.pdf`
  ];
  const seen = new Set();
  const candidates = [];
  for (const c of candidateOrder) {
    if (!c) continue;
    const cc = String(c);
    if (!seen.has(cc)) { seen.add(cc); candidates.push(cc); }
  }
  for (const c of candidates) {
    try {
      await s3Client.send(new HeadObjectCommand({ Bucket: INVOICE_BUCKET, Key: c }));
      return { foundKey: c, tried: candidates };
    } catch (err) { /* not found */ }
  }
  return { foundKey: null, tried: candidates };
}

app.get('/download', ensureAuth, async (req, res) => {
  try {
    const rawKey = req.query.key;
    if (!rawKey) return res.status(400).json({ error: 'query param "key" is required' });
    const s3 = new S3Client({ region: REGION });
    const { foundKey, tried } = await resolveExistingKey(s3, rawKey);
    if (!foundKey) return res.status(404).json({ error: 'No matching object found in S3', triedCandidates: tried });
    const command = new GetObjectCommand({ Bucket: INVOICE_BUCKET, Key: foundKey });
    const url = await getSignedUrl(s3, command, { expiresIn: 60 * 5 });
    return res.json({ url, key: foundKey });
  } catch (e) {
    console.error('Presign error:', e);
    return res.status(500).json({ error: e.message || 'failed to generate presigned URL' });
  }
});

app.get('/', (req, res) => res.send('Dynamo + S3 backend (Azure OIDC) running. Use /auth/start, POST /auth/callback, POST /auth/refresh, POST /auth/logout, /tables, /items, /download'));

app.listen(PORT, () => {
  console.log(`Server listening http://localhost:${PORT}  region=${REGION} defaultTable=${DEFAULT_TABLE}`);
  console.log(`Azure issuer: ${azureIssuer ? azureIssuer : 'NOT CONFIGURED (set AZURE_TENANT_ID)'}`);
  console.log(`FRONTEND_ORIGIN=${FRONTEND_ORIGIN}  NODE_ENV=${process.env.NODE_ENV || 'development'}`);
});                          
