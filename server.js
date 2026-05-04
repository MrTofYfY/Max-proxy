// ════════════════════════════════════════════════════════════
//  🔒 MAX SECURE PROXY SERVER v2
//  Шифрованный прокси для 3ds Max
//  AES-256-CBC + HMAC-SHA256 + Sessions + Rate Limit
//  Доступ: АДРЕС:ПОРТ
// ════════════════════════════════════════════════════════════

require('dotenv').config();
const express    = require('express');
const helmet     = require('helmet');
const cors       = require('cors');
const crypto     = require('crypto');
const CryptoJS   = require('crypto-js');
const rateLimit  = require('express-rate-limit');
const axios      = require('axios');
const os         = require('os');

const app = express();

// ════════════════════════════════════════════════════════════
//  ⚙️ ВСЯ КОНФИГУРАЦИЯ ИЗ .env
// ════════════════════════════════════════════════════════════

const C = {
  PORT:          parseInt(process.env.PORT) || 7749,
  SECRET_KEY:    process.env.SECRET_KEY,
  API_KEY:       process.env.API_KEY,
  HMAC_SECRET:   process.env.HMAC_SECRET,
  ALLOWED_IPS:   process.env.ALLOWED_IPS ? process.env.ALLOWED_IPS.split(',').map(s => s.trim()).filter(Boolean) : [],
  RATE_LIMIT:    parseInt(process.env.MAX_REQUESTS_PER_MINUTE) || 60,
  SESSION_TTL:   parseInt(process.env.SESSION_TTL) || 3600000,
  MAX_BODY:      process.env.MAX_BODY_SIZE || '10mb',
  TARGETS: {
    openai: {
      url: 'https://api.openai.com/v1',
      headers: {
        'Authorization': `Bearer ${process.env.OPENAI_API_KEY || ''}`,
        'Content-Type': 'application/json'
      }
    },
    custom: {
      url: process.env.CUSTOM_API_URL || 'https://httpbin.org',
      headers: { 'Content-Type': 'application/json' }
    }
  }
};

// Проверка что ключи заданы
['SECRET_KEY', 'API_KEY', 'HMAC_SECRET'].forEach(key => {
  if (!C[key]) {
    console.error(`\n❌ FATAL: ${key} не задан в .env файле!\n`);
    process.exit(1);
  }
});

// ════════════════════════════════════════════════════════════
//  🔐 ШИФРОВАНИЕ
// ════════════════════════════════════════════════════════════

const E = {
  iv()    { return crypto.randomBytes(16).toString('hex'); },
  token() { return crypto.randomBytes(32).toString('hex'); },

  encrypt(data) {
    const iv   = this.iv();
    const text = typeof data === 'string' ? data : JSON.stringify(data);
    const enc  = CryptoJS.AES.encrypt(text, C.SECRET_KEY, {
      iv:      CryptoJS.enc.Hex.parse(iv),
      mode:    CryptoJS.mode.CBC,
      padding: CryptoJS.pad.Pkcs7
    }).toString();
    const hmac = CryptoJS.HmacSHA256(iv + enc, C.HMAC_SECRET).toString();
    return { iv, data: enc, hmac, ts: Date.now() };
  },

  decrypt(obj) {
    // HMAC проверка
    const expected = CryptoJS.HmacSHA256(obj.iv + obj.data, C.HMAC_SECRET).toString();
    if (expected !== obj.hmac) throw new Error('HMAC_FAIL');

    // Timestamp проверка (5 минут)
    if (obj.ts && Date.now() - obj.ts > 300000) throw new Error('EXPIRED');

    const dec  = CryptoJS.AES.decrypt(obj.data, C.SECRET_KEY, {
      iv:      CryptoJS.enc.Hex.parse(obj.iv),
      mode:    CryptoJS.mode.CBC,
      padding: CryptoJS.pad.Pkcs7
    });
    const text = dec.toString(CryptoJS.enc.Utf8);
    if (!text) throw new Error('DECRYPT_FAIL');

    try { return JSON.parse(text); } catch { return text; }
  }
};

// ════════════════════════════════════════════════════════════
//  🗂️ СЕССИИ
// ════════════════════════════════════════════════════════════

const sessions = new Map();

setInterval(() => {
  const now = Date.now();
  for (const [t, s] of sessions) {
    if (now - s.created > C.SESSION_TTL) sessions.delete(t);
  }
}, 600000);

function createSession() {
  const token = E.token();
  sessions.set(token, { created: Date.now(), hits: 0 });
  return token;
}

function checkSession(token) {
  const s = sessions.get(token);
  if (!s) return false;
  if (Date.now() - s.created > C.SESSION_TTL) {
    sessions.delete(token);
    return false;
  }
  s.hits++;
  return true;
}

// ════════════════════════════════════════════════════════════
//  📝 ЛОГ
// ════════════════════════════════════════════════════════════

function log(level, msg) {
  console.log(`[${new Date().toISOString()}] [${level}] ${msg}`);
}

// ════════════════════════════════════════════════════════════
//  🛡️ MIDDLEWARE
// ════════════════════════════════════════════════════════════

app.use(helmet({ contentSecurityPolicy: false, crossOriginEmbedderPolicy: false }));
app.use(cors({ origin: '*', methods: ['GET','POST'], allowedHeaders: ['Content-Type','X-API-Key','X-Session-Token'] }));
app.use(express.json({ limit: C.MAX_BODY }));

// Rate limit
app.use(rateLimit({
  windowMs: 60000,
  max: C.RATE_LIMIT,
  message: { error: 'rate_limit', message: 'Too many requests' },
  standardHeaders: true,
  legacyHeaders: false
}));

// IP фильтр
app.use((req, res, next) => {
  if (C.ALLOWED_IPS.length > 0) {
    const ip = (req.headers['x-forwarded-for'] || req.ip || '').split(',')[0].trim();
    if (!C.ALLOWED_IPS.includes(ip)) {
      log('SECURITY', `Blocked IP: ${ip}`);
      return res.status(403).json({ error: 'ip_blocked' });
    }
  }
  next();
});

// API Key проверка
function authKey(req, res, next) {
  if (req.headers['x-api-key'] !== C.API_KEY) {
    log('SECURITY', `Bad API key from ${req.ip}`);
    return res.status(401).json({ error: 'bad_api_key' });
  }
  next();
}

// Session проверка
function authSession(req, res, next) {
  if (!checkSession(req.headers['x-session-token'])) {
    return res.status(401).json({ error: 'bad_session', message: 'POST /auth first' });
  }
  next();
}

// ════════════════════════════════════════════════════════════
//  📡 МАРШРУТЫ
// ════════════════════════════════════════════════════════════

// --- Статус ---
app.get('/', (req, res) => {
  res.json({
    status: 'online',
    service: 'MAX Secure Proxy v2',
    port: C.PORT,
    encryption: 'AES-256-CBC + HMAC-SHA256',
    endpoints: ['GET /', 'GET /health', 'POST /auth', 'POST /proxy', 'POST /proxy/direct', 'GET /stats', 'GET /connection-info']
  });
});

// --- Health (для Render) ---
app.get('/health', (req, res) => {
  res.json({ status: 'ok', uptime: process.uptime(), port: C.PORT });
});

// --- Информация для подключения из Max ---
app.get('/connection-info', (req, res) => {
  // Определяем внешний адрес
  const host = req.headers.host || `localhost:${C.PORT}`;
  res.json({
    message: 'Используй эти данные в 3ds Max',
    address: host.split(':')[0],
    port: parseInt(host.split(':')[1]) || 443,
    full_url: `${req.protocol}://${host}`,
    format_for_max: `${host.split(':')[0]}:${host.split(':')[1] || (req.protocol === 'https' ? 443 : C.PORT)}`,
    endpoints: {
      auth: '/auth',
      proxy: '/proxy',
      direct: '/proxy/direct'
    },
    headers_required: {
      'X-API-Key': '(ваш API_KEY из .env)',
      'X-Session-Token': '(получите через POST /auth)',
      'Content-Type': 'application/json'
    }
  });
});

// --- Авторизация ---
app.post('/auth', authKey, (req, res) => {
  const token = createSession();
  log('INFO', `Session created: ${token.substring(0, 8)}...`);
  res.json(E.encrypt({ ok: true, token, expires_in_ms: C.SESSION_TTL }));
});

// --- Шифрованный прокси ---
app.post('/proxy', authKey, authSession, async (req, res) => {
  try {
    const dec = E.decrypt(req.body);
    log('INFO', `Proxy → ${dec.target}${dec.path || ''}`);

    const t = C.TARGETS[dec.target];
    if (!t) {
      return res.json(E.encrypt({
        error: 'unknown_target',
        available: Object.keys(C.TARGETS)
      }));
    }

    const r = await axios({
      method:  dec.method || 'POST',
      url:     `${t.url}${dec.path || ''}`,
      headers: { ...t.headers, ...(dec.headers || {}) },
      data:    dec.body || undefined,
      timeout: 120000
    });

    log('INFO', `Proxy OK: ${r.status}`);
    res.json(E.encrypt({ ok: true, status: r.status, data: r.data }));

  } catch (err) {
    log('ERROR', `Proxy fail: ${err.message}`);
    const resp = { error: err.message };
    if (err.response) { resp.status = err.response.status; resp.api_error = err.response.data; }
    res.status(err.response?.status || 500).json(E.encrypt(resp));
  }
});

// --- Прямой прокси (без шифрования тела) ---
app.post('/proxy/direct', authKey, authSession, async (req, res) => {
  try {
    const { target, path, method, body, headers: h } = req.body;

    const t = C.TARGETS[target];
    if (!t) return res.status(400).json({ error: 'unknown_target', available: Object.keys(C.TARGETS) });

    const r = await axios({
      method:  method || 'POST',
      url:     `${t.url}${path || ''}`,
      headers: { ...t.headers, ...(h || {}) },
      data:    body || undefined,
      timeout: 120000
    });

    res.json({ ok: true, status: r.status, data: r.data });

  } catch (err) {
    log('ERROR', `Direct fail: ${err.message}`);
    res.status(err.response?.status || 500).json({
      error: err.message,
      api_error: err.response?.data
    });
  }
});

// --- Тест шифрования ---
app.post('/test/encrypt', authKey, (req, res) => {
  const data = req.body.data || { test: true, time: Date.now() };
  const enc  = E.encrypt(data);
  const dec  = E.decrypt(enc);
  res.json({ original: data, encrypted: enc, decrypted: dec, match: JSON.stringify(data) === JSON.stringify(dec) });
});

// --- Статистика ---
app.get('/stats', authKey, (req, res) => {
  res.json(E.encrypt({
    uptime_sec: Math.round(process.uptime()),
    memory_mb: Math.round(process.memoryUsage().rss / 1048576),
    active_sessions: sessions.size,
    port: C.PORT
  }));
});

// --- 404 ---
app.use((req, res) => res.status(404).json({ error: 'not_found' }));

// ════════════════════════════════════════════════════════════
//  🚀 ЗАПУСК
// ════════════════════════════════════════════════════════════

// Получаем локальный IP
function getLocalIP() {
  const nets = os.networkInterfaces();
  for (const name of Object.keys(nets)) {
    for (const net of nets[name]) {
      if (net.family === 'IPv4' && !net.internal) return net.address;
    }
  }
  return '127.0.0.1';
}

app.listen(C.PORT, '0.0.0.0', () => {
  const localIP = getLocalIP();
  console.log('');
  console.log('╔════════════════════════════════════════════════════════╗');
  console.log('║          🔒 MAX SECURE PROXY SERVER v2                ║');
  console.log('╠════════════════════════════════════════════════════════╣');
  console.log('║                                                        ║');
  console.log('║  🌐 АДРЕСА ДЛЯ ПОДКЛЮЧЕНИЯ:                           ║');
  console.log('║                                                        ║');
  console.log(`║  Локально:    127.0.0.1:${C.PORT}                         ║`);
  console.log(`║  В сети:      ${(localIP + ':' + C.PORT).padEnd(40)} ║`);
  console.log('║                                                        ║');
  console.log('║  ┌──────────────────────────────────────────┐          ║');
  console.log(`║  │  В 3ds Max вставь:  ${(localIP + ':' + C.PORT).padEnd(21)}│          ║`);
  console.log('║  └──────────────────────────────────────────┘          ║');
  console.log('║                                                        ║');
  console.log('║  После деплоя на Render:                               ║');
  console.log('║  your-app.onrender.com:443                             ║');
  console.log('║                                                        ║');
  console.log('╠════════════════════════════════════════════════════════╣');
  console.log('║  Шифрование: AES-256-CBC + HMAC-SHA256                 ║');
  console.log(`║  Rate Limit: ${C.RATE_LIMIT} req/min                                ║`);
  console.log(`║  Сессия:     ${C.SESSION_TTL / 60000} мин                                      ║`);
  console.log(`║  IP фильтр:  ${C.ALLOWED_IPS.length > 0 ? C.ALLOWED_IPS.join(', ') : 'выключен (все разрешены)'}               ║`);
  console.log('╚════════════════════════════════════════════════════════╝');
  console.log('');
});

process.on('SIGTERM', () => process.exit(0));
process.on('SIGINT',  () => process.exit(0));
