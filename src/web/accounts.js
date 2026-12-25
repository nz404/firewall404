'use strict';
const crypto = require('node:crypto');
const bcrypt = require('bcryptjs');
const { TOTP, Secret } = require('otpauth');
const { databaseAccess } = require('./database.js');
const QR = require('qrcode');
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const token = (n = 32) => crypto.randomBytes(n).toString('hex');
const fail = (message, status = 400) => {
  throw Object.assign(new Error(message), { httpStatus: status });
};
const minute = 60000,
  windowMs = 15 * minute;
const passwordOK = (p) =>
  typeof p === 'string' && p.length >= 12 && Buffer.byteLength(p) <= 72 && !p.includes('\0');
const usernameOK = (u) => typeof u === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/.test(u);
const validRole = (r) => ['admin', 'viewer'].includes(r);
const totp = (secret, label) =>
  new TOTP({ issuer: 'Firewall 404', label, secret: Secret.fromBase32(secret) });
function passwordHash(p) {
  if (!passwordOK(p)) fail('Password minimal 12 karakter dan maksimal 72 byte');
  return bcrypt.hashSync(p, 12);
}

function matches(password, hash) {
  return (
    typeof password === 'string' && Buffer.byteLength(password) <= 72 && bcrypt.compareSync(password, hash)
  );
}

function accountStore(db) {
  const { one, all, run, tx } = databaseAccess(db);
  const policy = () => one('SELECT minutes,attempts,retention,backend FROM settings WHERE id=1');
  const audit = (user, ip, action, detail = '') =>
    run(
      'INSERT INTO audit_logs(username,ip,action,detail) VALUES(?,?,?,?)',
      String(user).slice(0, 64),
      ip,
      action,
      String(detail).slice(0, 2000),
    );
  function prune() {
    const now = Date.now(),
      { retention } = policy();
    run('DELETE FROM sessions WHERE expires<=?', now);
    run('UPDATE sessions SET pending=NULL,pending_until=NULL WHERE pending_until<=?', now);
    run('DELETE FROM login_limits WHERE expires<=?', now);
    if (retention) run("DELETE FROM audit_logs WHERE at<datetime('now',?)", `-${retention} days`);
  }

  function limit(ip, name, scope) {
    const keys = [scope + '-ip:' + ip, scope + '-user:' + name];
    const now = Date.now(),
      { attempts } = policy();
    for (const k of keys) {
      const row = one('SELECT * FROM login_limits WHERE key=?', k);
      if (row && row.expires > now && row.count >= attempts)
        fail('Terlalu banyak percobaan. Coba lagi dalam 15 menit.', 429);
    }
    return (ok) => {
      if (ok) {
        for (const k of keys) run('DELETE FROM login_limits WHERE key=?', k);
      } else {
        for (const k of keys)
          run(
            `INSERT INTO login_limits(key,count,expires) VALUES(?,1,?)
          ON CONFLICT(key) DO UPDATE SET count=CASE WHEN expires<=? THEN 1 ELSE count+1 END,
          expires=excluded.expires`,
            k,
            now + windowMs,
            now,
          );
        audit(name, ip, scope + '.fail');
      }
    };
  }

  function verifyCode(u, value) {
    const code = typeof value === 'string' ? value.trim().toLowerCase() : '';
    if (/^[0-9a-f]{16}$/.test(code)) {
      return run('DELETE FROM recovery_codes WHERE user_id=? AND code_hash=?', u.id, sha(code)).changes === 1;
    }
    if (!/^\d{6}$/.test(code)) return false;
    const timestamp = Date.now();
    const d = totp(u.totp_secret, u.username).validate({ token: code, window: 1, timestamp });
    if (d === null) return false;
    const step = Math.floor(timestamp / 30000) + d;
    return run('UPDATE users SET totp_step=? WHERE id=? AND totp_step<?', step, u.id, step).changes === 1;
  }

  function login(b, ip, agent) {
    const name = typeof b.username === 'string' && b.username.length <= 64 ? b.username : '';
    const result = limit(ip, name, 'login');
    const u = one('SELECT * FROM users WHERE username=?', name);
    if (!u || !matches(b.password, u.pass_hash)) {
      result(false);
      fail('Login gagal', 401);
    }
    if (u.totp_enabled && !b.code) fail('Masukkan kode 2FA', 401);
    const sid = token(),
      now = Date.now(),
      age = policy().minutes * 60;
    const success = tx(() => {
      if (u.totp_enabled && !verifyCode(u, b.code)) return false;
      run(
        `INSERT INTO sessions(id,sid_hash,user_id,csrf,ip,agent,created,expires)
        VALUES(?,?,?,?,?,?,?,?)`,
        token(16),
        sha(sid),
        u.id,
        token(),
        ip,
        String(agent || '').slice(0, 200),
        now,
        now + age * 1000,
      );
      audit(name, ip, 'login.ok');
      return true;
    });
    result(success);
    if (!success) fail('Login gagal', 401);
    return { sid, age };
  }

  function session(cookie) {
    const sid = /(?:^|;\s*)sid=([a-f0-9]{64})(?:;|$)/.exec(cookie || '')?.[1];
    if (!sid) return;
    return one(
      `SELECT s.id,s.csrf,s.expires,s.user_id uid,u.username user,u.role,u.lang,u.theme,
      u.totp_enabled totp FROM sessions s JOIN users u ON s.user_id=u.id
      WHERE s.sid_hash=? AND s.expires>?`,
      sha(sid),
      Date.now(),
    );
  }

  function reauth(s, b, ip) {
    const check = limit(ip, s.user, 'reauth');
    const valid = matches(b.password, one('SELECT pass_hash FROM users WHERE id=?', s.uid).pass_hash);
    check(valid);
    if (!valid) fail('Password salah', 403);
  }
  const revokeOthers = (s) => run('DELETE FROM sessions WHERE user_id=? AND id<>?', s.uid, s.id);
  const account = (s) => one('SELECT * FROM users WHERE id=?', s.uid);
  function recovery(uid) {
    const codes = Array.from({ length: 8 }, () => token(8));
    run('DELETE FROM recovery_codes WHERE user_id=?', uid);
    for (const code of codes)
      run('INSERT INTO recovery_codes(user_id,code_hash) VALUES(?,?)', uid, sha(code));
    return { codes };
  }
  const profileRoutes = {
    'GET /api/me': ({ s }) => ({
      user: s.user,
      csrf: s.csrf,
      role: s.role,
      lang: s.lang,
      theme: s.theme,
      totp: !!s.totp,
      expires: s.expires,
      remainingMs: Math.max(0, s.expires - Date.now()),
    }),
    'GET /api/settings': ({ s }) => {
      const admin = s.role === 'admin';
      const sessions = all(
        `SELECT s.id,s.created,s.expires,s.ip,s.agent,u.username FROM sessions s
        JOIN users u ON u.id=s.user_id WHERE s.expires>? AND (?=1 OR u.id=?) ORDER BY s.created DESC`,
        Date.now(),
        Number(admin),
        s.uid,
      ).map((row) => ({ ...row, current: row.id === s.id }));
      return {
        sessions,
        policy: admin ? policy() : undefined,
        users: admin ? all('SELECT id,username,role,totp_enabled FROM users ORDER BY username') : undefined,
        remaining: one('SELECT count(*) n FROM recovery_codes WHERE user_id=?', s.uid).n,
      };
    },
    'POST /api/sessions/revoke': ({ s, b, log }) =>
      tx(() => {
        if (typeof b.id !== 'string' || !/^[a-f0-9]{32}$/.test(b.id)) fail('Sesi tidak valid');
        const target = one('SELECT user_id FROM sessions WHERE id=? AND expires>?', b.id, Date.now());
        if (!target || (target.user_id !== s.uid && s.role !== 'admin')) fail('Sesi tidak ditemukan', 404);
        run('DELETE FROM sessions WHERE id=?', b.id);
        log('session.revoke', 'user_id=' + target.user_id);
        return { signedOut: b.id === s.id };
      }),
    'POST /api/preferences': ({ b, s }) => {
      if (!['id', 'en'].includes(b.lang) || !['light', 'dark'].includes(b.theme))
        fail('Preferensi tidak valid');
      run('UPDATE users SET lang=?,theme=? WHERE id=?', b.lang, b.theme, s.uid);
    },
    'POST /api/password': ({ b, s, log }) =>
      tx(() => {
        if (b.newPassword === b.password) fail('Pilih password baru yang berbeda');
        run('UPDATE users SET pass_hash=? WHERE id=?', passwordHash(b.newPassword), s.uid);
        run('DELETE FROM sessions WHERE user_id=?', s.uid);
        log('password.change');
        return { signedOut: true };
      }),
  };

  const administrationRoutes = {
    'POST /api/users/create': ({ b, log }) =>
      tx(() => {
        if (!usernameOK(b.username) || !validRole(b.role)) fail('Username atau role tidak valid');
        if (one('SELECT 1 FROM users WHERE username=?', b.username)) fail('Username sudah digunakan');
        run(
          'INSERT INTO users(username,pass_hash,role) VALUES(?,?,?)',
          b.username,
          passwordHash(b.newPassword),
          b.role,
        );
        log('user.create', b.username + ' ' + b.role);
      }),
    'POST /api/users/update': ({ b, s, log }) =>
      tx(() => {
        if (!Number.isSafeInteger(b.id) || b.id === s.uid) fail('Tidak dapat mengubah akun sendiri di sini');
        const u = one('SELECT username,role FROM users WHERE id=?', b.id);
        if (!u) fail('Akun tidak ditemukan');
        if (b.action === 'delete') {
          run('DELETE FROM users WHERE id=?', b.id);
        } else if (b.action === 'role' && validRole(b.role)) {
          run('UPDATE users SET role=? WHERE id=?', b.role, b.id);
        } else if (b.action === 'reset') {
          run('UPDATE users SET pass_hash=? WHERE id=?', passwordHash(b.newPassword), b.id);
        } else fail('Perubahan akun tidak valid');
        if (!one("SELECT 1 FROM users WHERE role='admin'")) fail('Minimal satu admin diperlukan');
        run('DELETE FROM sessions WHERE user_id=?', b.id);
        log('user.' + b.action, u.username + (b.action === 'role' ? ' ' + b.role : ''));
      }),
    'POST /api/policy': ({ b, log }) =>
      tx(() => {
        const { minutes, attempts, retention } = b;
        if (
          ![minutes, attempts, retention].every(Number.isInteger) ||
          minutes < 5 ||
          minutes > 10080 ||
          attempts < 3 ||
          attempts > 20 ||
          retention < 0 ||
          retention > 3650
        )
          fail('Batas kebijakan tidak valid');
        run('UPDATE settings SET minutes=?,attempts=?,retention=? WHERE id=1', minutes, attempts, retention);
        run('UPDATE sessions SET expires=min(expires,created+?)', minutes * minute);
        prune();
        log('settings.policy', JSON.stringify({ minutes, attempts, retention }));
      }),
  };

  const factorRoutes = {
    'POST /api/2fa/setup': async ({ s, log }) => {
      if (s.totp) fail('2FA sudah aktif');
      const secret = new Secret({ size: 20 }).base32;
      const qr = await QR.toDataURL(totp(secret, s.user).toString());
      if (
        !run(
          `UPDATE sessions SET pending=?,pending_until=? WHERE id=? AND expires>?
        AND EXISTS(SELECT 1 FROM users WHERE id=? AND totp_enabled=0)`,
          secret,
          Date.now() + 10 * minute,
          s.id,
          Date.now(),
          s.uid,
        ).changes
      )
        fail('Sesi tidak valid');
      log('2fa.setup');
      return { secret, qr };
    },
    'POST /api/2fa/enable': ({ s, b, ip, log }) => {
      const pending = one('SELECT pending FROM sessions WHERE id=? AND pending_until>?', s.id, Date.now());
      if (!pending || s.totp) fail('Buat QR baru terlebih dahulu');
      const check = limit(ip, s.user, 'factor');
      const now = Date.now();
      const d =
        typeof b.code === 'string' && /^\d{6}$/.test(b.code)
          ? totp(pending.pending, s.user).validate({ token: b.code, window: 1, timestamp: now })
          : null;
      check(d !== null);
      if (d === null) fail('Kode salah');
      return tx(() => {
        run(
          'UPDATE users SET totp_secret=?,totp_enabled=1,totp_step=? WHERE id=?',
          pending.pending,
          Math.floor(now / 30000) + d,
          s.uid,
        );
        run('UPDATE sessions SET pending=NULL,pending_until=NULL WHERE id=?', s.id);
        revokeOthers(s);
        log('2fa.enable');
        return recovery(s.uid);
      });
    },
    'POST /api/2fa/disable': ({ s, b, log, ip }) => {
      const check = limit(ip, s.user, 'factor');
      const success = tx(() => {
        if (!s.totp || !verifyCode(account(s), b.code)) return false;
        run('UPDATE users SET totp_secret=NULL,totp_enabled=0,totp_step=0 WHERE id=?', s.uid);
        run('DELETE FROM recovery_codes WHERE user_id=?', s.uid);
        revokeOthers(s);
        log('2fa.disable');
        return true;
      });
      check(success);
      if (!success) fail('Kode salah');
    },
    'POST /api/2fa/recovery': ({ s, log }) =>
      tx(() => {
        if (!s.totp) fail('Aktifkan 2FA terlebih dahulu');
        log('2fa.recovery');
        return recovery(s.uid);
      }),
  };

  const handlers = {
    ...profileRoutes,
    ...administrationRoutes,
    ...factorRoutes,
    'POST /api/logout': ({ s, log }) =>
      tx(() => {
        run('DELETE FROM sessions WHERE id=?', s.id);
        log('logout');
        return { signedOut: true };
      }),
  };
  return { login, session, reauth, audit, handlers, prune, tx };
}

module.exports = { accountStore, usernameOK, passwordHash };
