'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { DatabaseSync } = require('node:sqlite');
const { migrate, repository } = require('./rules.js');
const { accountStore, usernameOK, passwordHash } = require('./accounts.js');

const MIB = 1024 * 1024;
const PUBLIC_FILES = new Map([
  ['/', ['index.html', 'text/html']],
  ['/app.js', ['app.js', 'text/javascript']],
  ['/linux.js', ['linux.js', 'text/javascript']],
  ['/language.js', ['language.js', 'text/javascript']],
  ['/app.css', ['app.css', 'text/css']],
]);

const RESPONSE_HEADERS = {
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
  'Content-Security-Policy':
    "default-src 'self'; img-src 'self' data:; script-src 'self'; style-src 'self'; frame-ancestors 'none'",
};

// Semua rute baru memerlukan admin dan semua POST terautentikasi
// memerlukan password ulang, kecuali yang didaftarkan di bawah.
const VIEWER_ROUTES = new Set([
  'GET /api/me',
  'GET /api/state',
  'GET /api/settings',
  'POST /api/preferences',
  'POST /api/password',
  'POST /api/logout',
  'POST /api/sessions/revoke',
  'POST /api/2fa/setup',
  'POST /api/2fa/enable',
  'POST /api/2fa/disable',
  'POST /api/2fa/recovery',
]);
const WITHOUT_REAUTH = new Set(['/api/logout', '/api/preferences', '/api/preview']);

function openDatabase(file) {
  const db = new DatabaseSync(file);
  db.exec(fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8'));
  migrate(db);
  return db;
}

function runHelper(command, data) {
  // Identitas Linux tetap sama agar instalasi lama memakai sudoers dan state yang sama.
  const output = execFileSync('/usr/bin/sudo', ['-n', '/usr/local/sbin/natpanel-fw', command], {
    input: data ? JSON.stringify(data) : '',
    encoding: 'utf8',
    timeout: 120000,
    maxBuffer: 40 * MIB,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  return JSON.parse(output);
}

function clientIp(req) {
  const address = req.socket.remoteAddress.replace('::ffff:', '');
  const forwarded = req.headers['x-forwarded-for'];
  return address === process.env.TRUSTED_PROXY && forwarded ? forwarded.split(',').pop().trim() : address;
}

function cookie(sid, age) {
  const secure = process.env.COOKIE_SECURE === '0' ? '' : '; Secure';
  return `sid=${sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${age}${secure}`;
}

function sendJson(res, status, data, headers = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json', ...RESPONSE_HEADERS, ...headers });
  res.end(JSON.stringify(data));
}

function serveFile(res, [filename, type]) {
  const data = fs.readFileSync(path.join(__dirname, 'public', filename));
  res.writeHead(200, { 'Content-Type': type + '; charset=utf-8', ...RESPONSE_HEADERS });
  res.end(data);
}

function rejectRequest(httpStatus, message) {
  throw Object.assign(new Error(message), { httpStatus });
}

async function readBody(req, url) {
  if (!String(req.headers['content-type']).startsWith('application/json')) rejectRequest(415, 'JSON saja');
  const limit = url === '/api/restore' ? 32 * MIB : MIB;
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > limit) rejectRequest(413, 'Terlalu besar');
    chunks.push(chunk);
  }
  const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
  if (!body || Array.isArray(body) || typeof body !== 'object') rejectRequest(400, 'Objek JSON wajib');
  return body;
}

function requestHandler(accounts, routes) {
  return async (req, res) => {
    try {
      const url = req.url.split('?')[0];
      const ip = clientIp(req);
      const asset = PUBLIC_FILES.get(url);
      if (asset) return serveFile(res, asset);

      const isPost = req.method === 'POST';
      const body = isPost ? await readBody(req, url) : {};
      if (isPost && url === '/api/login') {
        const { sid, age } = accounts.login(body, ip, req.headers['user-agent']);
        return sendJson(res, 200, {}, { 'Set-Cookie': cookie(sid, age) });
      }

      const session = accounts.session(req.headers.cookie);
      if (!session) rejectRequest(401, 'Silakan login');
      const route = req.method + ' ' + url;
      const handler = routes[route];
      if (!handler) rejectRequest(404, 'Tidak ditemukan');
      if (session.role !== 'admin' && !VIEWER_ROUTES.has(route)) rejectRequest(403, 'Khusus admin');
      if (isPost) {
        if (req.headers['x-csrf-token'] !== session.csrf) rejectRequest(403, 'CSRF token salah');
        if (!WITHOUT_REAUTH.has(url)) accounts.reauth(session, body, ip);
      }

      const log = (action, detail) => accounts.audit(session.user, ip, action, detail);
      const result = (await handler({ b: body, s: session, ip, log })) ?? {};
      sendJson(res, 200, result, result.signedOut ? { 'Set-Cookie': cookie('', 0) } : {});
    } catch (error) {
      const message =
        error instanceof SyntaxError ? 'JSON tidak valid' : String(error.stderr || error.message).trim();
      sendJson(res, error.httpStatus || 400, {
        error: message,
        ...(message === 'Masukkan kode 2FA' ? { need2fa: true } : {}),
      });
    }
  };
}

function startMaintenance(server, store, accounts) {
  const cleanup = setInterval(() => {
    try {
      accounts.prune();
    } catch (error) {
      console.error('Pemeliharaan database gagal', error.message);
    }
  }, 15 * 60000);

  // Watchdog root memulihkan firewall. Sinkronkan SQLite meski browser ditutup.
  let deadline = 0;
  const reconciliation = setInterval(() => {
    try {
      if (!store.pending()) {
        deadline = 0;
        return;
      }
      if (Date.now() >= deadline) deadline = store.sync().deadline || 0;
    } catch (error) {
      deadline = Date.now() + 2000;
      console.error('Rekonsiliasi tertunda', error.message);
    }
  }, 1000);
  cleanup.unref();
  reconciliation.unref();
  server.on('close', () => {
    clearInterval(cleanup);
    clearInterval(reconciliation);
  });
}

function createServer(db, helper = runHelper) {
  const store = repository(db, helper);
  const accounts = accountStore(db);
  store.sync();
  accounts.prune();

  const routes = {
    ...store.handlers,
    ...accounts.handlers,
    'GET /api/state': () => {
      if (store.pending()) store.sync();
      const state = helper('status');
      if (!state.pending && store.pending()) store.sync();
      return { ...state, rules: store.rules(), aliases: store.aliases() };
    },
    'GET /api/audit': () => db.prepare('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 100').all(),
  };
  const server = http.createServer(requestHandler(accounts, routes));
  startMaintenance(server, store, accounts);
  return server;
}

function setLocalPassword(db, user) {
  const password = fs.readFileSync(0, 'utf8').replace(/\r?\n$/, '');
  if (!usernameOK(user)) throw new Error('Username tidak valid');
  const accounts = accountStore(db);
  accounts.tx(() => {
    db.prepare(
      `INSERT INTO users(username,pass_hash,role) VALUES(?,?,'admin')
      ON CONFLICT(username) DO UPDATE SET pass_hash=excluded.pass_hash`,
    ).run(user, passwordHash(password));
    db.prepare('DELETE FROM sessions WHERE user_id=(SELECT id FROM users WHERE username=?)').run(user);
    accounts.audit(user, 'local', 'password.cli');
  });
}

if (require.main === module) {
  const db = openDatabase(process.env.DB || '/var/lib/natpanel/natpanel.db');
  const [command, user] = process.argv.slice(2);
  if (command === 'has-users') {
    console.log(db.prepare('SELECT count(*) n FROM users').get().n);
    db.close();
  } else if (command === 'passwd') {
    setLocalPassword(db, user);
    db.close();
    console.log('Password tersimpan dan semua sesi akun dicabut.');
  } else {
    createServer(db).listen(+process.env.PORT || 8080, process.env.HOST || '127.0.0.1');
  }
}

module.exports = { openDatabase, createServer };
