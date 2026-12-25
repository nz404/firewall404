'use strict';
const crypto = require('node:crypto');
const { databaseAccess } = require('./database.js');

const columns = [
  'family',
  'type',
  'proto',
  'in_if',
  'out_if',
  'sources',
  'sources6',
  'dport',
  'dest_ip',
  'dest_ip6',
  'dest_port',
  'to_source',
  'to_source6',
  'name',
  'grp',
  'note',
  'enabled',
  'chain',
  'action',
  'priority',
  'starts',
  'expires',
  'rate',
  'connections',
  'logging',
  'source_alias',
  'port_alias',
];
const additions = {
  family: 'ipv4',
  sources6: '',
  dest_ip6: '',
  to_source6: '',
  chain: '',
  action: '',
  source_alias: '',
  port_alias: '',
};
const numbers = { priority: 1000, starts: 0, expires: 0, rate: 0, connections: 0, logging: 0 };
const fail = (m) => {
  throw new Error(m);
};

// Hanya nama tabel dan kolom konstan dari migrasi lokal yang dipakai untuk DDL.
function addMissingColumns(db, table, defaults) {
  const existing = new Set(
    db
      .prepare(`PRAGMA table_info(${table})`)
      .all()
      .map((column) => column.name),
  );
  for (const [name, value] of Object.entries(defaults)) {
    if (existing.has(name)) continue;
    const type = typeof value === 'number' ? 'INTEGER' : 'TEXT';
    const literal = typeof value === 'number' ? value : `'${value}'`;
    db.exec(`ALTER TABLE ${table} ADD COLUMN ${name} ${type} NOT NULL DEFAULT ${literal}`);
  }
}

function migrate(db) {
  db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL');
  databaseAccess(db).tx(() => {
    const version = db.prepare('PRAGMA user_version').get().user_version;
    if (version > 4) fail('Versi database lebih baru dari aplikasi');
    addMissingColumns(db, 'rules', { ...additions, ...numbers });
    if (version < 2)
      db.exec(`UPDATE rules SET type='redirect' WHERE family='ipv4' AND type='dnat'
        AND coalesce(dest_ip,'')='' AND coalesce(dest_port,'')<>'';
        PRAGMA user_version=2`);
    // Semua pengguna sebelum v3 memiliki hak admin.
    addMissingColumns(db, 'users', { role: 'admin', lang: 'id', theme: 'light' });
    db.exec('PRAGMA user_version=4');
  });
}

function id(n) {
  if (!Number.isSafeInteger(n) || n <= 0) fail('ID rule tidak valid');
  return n;
}

function clean(r, legacy = false) {
  if (!r || typeof r !== 'object' || Array.isArray(r)) fail('Rule tidak valid');
  const out = {};
  for (const k of columns) {
    const value = r[k];
    if (Object.hasOwn(numbers, k)) {
      if (value !== undefined && !Number.isSafeInteger(value)) fail('Angka tidak valid untuk ' + k);
      out[k] = value ?? numbers[k];
    } else if (k === 'enabled') {
      if (![true, false, 1, 0].includes(value)) fail('Status aktif wajib berupa boolean atau 0/1');
      out.enabled = Number(value);
    } else {
      const v = legacy && value === null ? '' : value === undefined ? '' : value;
      if (typeof v !== 'string' || v.length > 1000 || v.includes('\0')) fail('Nilai tidak valid untuk ' + k);
      out[k] = v;
    }
  }
  if (legacy) {
    if ((out.family && out.family !== 'ipv4') || out.sources6 || out.dest_ip6 || out.to_source6)
      fail('Format v1 hanya IPv4');
    out.family = 'ipv4';
    if (out.type === 'dnat' && !out.dest_ip && out.dest_port) out.type = 'redirect';
  }
  const endpoint = /^\[([a-fA-F0-9:.]+)\]:(\d{1,5})$/.exec(out.dest_ip6);
  if (out.type === 'dnat' && endpoint) {
    if (out.dest_port && out.dest_port !== endpoint[2]) fail('Port tujuan tidak konsisten');
    out.dest_ip6 = endpoint[1];
    out.dest_port = endpoint[2];
  }
  return out;
}

function repository(db, fw) {
  const { one: query, run, tx } = databaseAccess(db);
  const meta = (key) => query('SELECT value FROM meta WHERE key=?', key)?.value;
  const set = (key, value) => run('INSERT OR REPLACE INTO meta(key,value) VALUES(?,?)', key, value);
  const revision = () => meta('fw_revision') || 'legacy';
  const rules = () =>
    db
      .prepare('SELECT * FROM rules ORDER BY priority,grp,id')
      .all()
      .map((row) => {
        for (const k of columns) if (row[k] === null) row[k] = '';
        return row;
      });
  const aliases = () => db.prepare('SELECT * FROM aliases ORDER BY name').all();
  const config = () => ({ rules: rules(), aliases: aliases() });
  const pending = () => JSON.parse(meta('pending') || 'null');
  const remove = (key) => run('DELETE FROM meta WHERE key=?', key);
  function saveAlias(r) {
    if (!r || typeof r.name !== 'string' || !/^[\w.-]{1,48}$/.test(r.name)) fail('Nama alias tidak valid');
    const parts = ['sources', 'sources6', 'ports'].map((k) => {
      if (typeof r[k] !== 'string' || r[k].length > 1000) fail('Alias tidak valid');
      return r[k];
    });
    run('INSERT INTO aliases(name,sources,sources6,ports) VALUES(?,?,?,?)', r.name, ...parts);
  }

  function sync(confirm = false, log) {
    const p = pending();
    const result = fw('sync', { ...config(), revision: revision(), base: p?.base, confirm }) || {};
    if (!p || result.deadline) return result;
    tx(() => {
      if (result.rolledBack) {
        replace(p.before.rules, 3, p.before.aliases);
        set('fw_revision', p.base);
        if (p.undo === undefined) remove('previous');
        else set('previous', p.undo);
        run('UPDATE settings SET backend=? WHERE id=1', p.backend);
        if (log && !confirm) log('firewall.cancel', p.next);
        else
          run(
            "INSERT INTO audit_logs(username,ip,action,detail) VALUES('system','local','firewall.timeout',?)",
            p.next,
          );
      } else if (log) log('firewall.confirm', p.next);
      remove('pending');
    });
    return result;
  }

  function settle(b, log, confirm, session) {
    const p = pending();
    if (!p || b.revision !== p.next) fail('Tidak ada perubahan ini yang menunggu konfirmasi');
    if (confirm) {
      if (p.session && p.session !== session?.id) fail('Konfirmasi dari sesi yang menerapkan rule Linux');
      const result = sync(true, log);
      if (result.rolledBack) fail('Batas konfirmasi telah berakhir');
      return result;
    }
    fw('sync', { ...p.before, revision: p.base });
    const result = sync(false, log);
    if (!result.rolledBack) fail('Pembatalan gagal');
    return result;
  }

  function insert(r, keepId = false, legacy = false) {
    const values = clean(r, legacy);
    if (keepId) values.id = id(r.id);
    const keys = Object.keys(values);
    run(`INSERT INTO rules(${keys}) VALUES(${keys.map((k) => ':' + k)})`, values);
  }

  function edit(r) {
    if (r.id === undefined) return insert(r);
    const sql = `UPDATE rules SET ${columns.map((k) => k + '=:' + k)} WHERE id=:id`;
    if (!run(sql, { ...clean(r), id: id(r.id) }).changes) fail('Rule tidak ditemukan');
  }

  function replace(list, version, groups = []) {
    if (!Array.isArray(list) || list.length > 500) fail('Backup harus memuat maksimal 500 rule');
    if (![1, 2, 3].includes(version)) fail('Versi backup tidak didukung');
    if (!Array.isArray(groups) || groups.length > 100 || (version !== 3 && groups.length))
      fail('Daftar alias tidak valid');
    run('DELETE FROM rules');
    run('DELETE FROM aliases');
    groups.forEach(saveAlias);
    for (const r of list) insert(r, true, version === 1);
  }

  function preview(r) {
    db.exec('BEGIN IMMEDIATE');
    try {
      edit(r);
      return fw('preview', { revision: revision(), ...config() });
    } finally {
      db.exec('ROLLBACK');
    }
  }

  function change(action, log, mutate, backend, forwarding, external) {
    let attempted = false;
    sync();
    if (pending()) fail('Konfirmasi atau batalkan perubahan sebelumnya');
    try {
      return tx(() => {
        const before = config(),
          base = revision(),
          undo = meta('previous');
        const prior = query('SELECT backend FROM settings WHERE id=1').backend;
        const detail = mutate(),
          next = crypto.randomBytes(16).toString('hex');
        if (!backend && !forwarding && !external) set('previous', JSON.stringify(before));
        set('fw_revision', next);
        set('pending', JSON.stringify({ before, base, next, undo, backend: prior, session: external?.session }));
        if (!external) log(action, detail);
        attempted = true;
        const response = fw('apply', { ...config(), revision: base, next, backend, forwarding, live: external?.edit });
        if (!Number.isSafeInteger(response?.deadline) || response.revision !== next)
          fail('Helper tidak mengaktifkan rollback');
        if (external) log(action, JSON.stringify(response.audit));
        return response;
      });
    } catch (error) {
      // Rekonsiliasi hanya setelah transaksi SQLite dibatalkan.
      if (attempted) {
        try {
          sync();
        } catch (e) {
          fail('Pemulihan tertunda. ' + e.message);
        }
      }
      throw error;
    }
  }

  const handlers = {
    'GET /api/live': () => fw('live'),
    'POST /api/live': ({ b, s, log }) => {
      if (!b.edit || typeof b.edit !== 'object' || Array.isArray(b.edit)) fail('Form edit Linux tidak valid');
      return change('linux.replace', log, () => {
        if (b.revision !== revision()) fail('Revisi berubah. Muat ulang daftar.');
      }, undefined, undefined, { edit: b.edit, session: s?.id });
    },
    'POST /api/confirm': ({ b, log, s }) => settle(b, log, true, s),
    'POST /api/cancel': ({ b, log }) => settle(b, log, false),
    'POST /api/ipforward': ({ b, log }) => {
      if (!['ipv4', 'ipv6'].includes(b.family)) fail('Keluarga tidak valid');
      return change('system.ipforward', log, () => b.family, undefined, b.family);
    },
    'POST /api/aliases': ({ b, log }) =>
      change('alias.change', log, () => {
        if (typeof b.name !== 'string' || !['create', 'update', 'delete'].includes(b.operation))
          fail('Alias tidak valid');
        if (b.operation !== 'create' && !run('DELETE FROM aliases WHERE name=?', b.name).changes)
          fail('Alias tidak ditemukan');
        if (b.operation !== 'delete') saveAlias(b);
        return b.operation + ' ' + b.name;
      }),
    'POST /api/move': ({ b, log }) =>
      change('rule.move', log, () => {
        if (!['up', 'down'].includes(b.direction) || b.revision !== revision()) fail('Urutan tidak valid');
        const rows = rules(),
          i = rows.findIndex((r) => r.id === id(b.id)),
          j = i + (b.direction === 'up' ? -1 : 1);
        if (i < 0 || !rows[j]) fail('Urutan tidak valid');
        [rows[i], rows[j]] = [rows[j], rows[i]];
        rows.forEach((r, k) => run('UPDATE rules SET priority=? WHERE id=?', (k + 1) * 10, r.id));
        return b.id + ' ' + b.direction;
      }),
    'POST /api/backend': ({ b, log }) => {
      if (!['auto', 'nftables', 'iptables'].includes(b.backend)) fail('Backend tidak valid');
      return change(
        'settings.backend',
        log,
        () => {
          run('UPDATE settings SET backend=? WHERE id=1', b.backend);
          return b.backend;
        },
        b.backend,
      );
    },
    'GET /api/backup': () => ({ version: 3, ...config() }),
    'POST /api/preview': ({ b }) => preview(b),
    'POST /api/rules': ({ b, log }) =>
      change(b.id === undefined ? 'rule.create' : 'rule.update', log, () => {
        if (b.previewRevision !== undefined && b.previewRevision !== revision())
          fail('Rule sudah berubah, muat ulang preview');
        edit(b);
        return JSON.stringify(clean(b));
      }),
    'POST /api/delete': ({ b, log }) =>
      change('rule.delete', log, () => {
        const old = query('SELECT * FROM rules WHERE id=?', id(b.id));
        if (!old) fail('Rule tidak ditemukan');
        run('DELETE FROM rules WHERE id=?', b.id);
        return JSON.stringify(old);
      }),
    'POST /api/restore': ({ b, log }) =>
      change('rule.restore', log, () => {
        if (b.version === 3 && !Array.isArray(b.aliases)) fail('Daftar alias wajib');
        replace(b.rules, b.version, b.aliases);
        return b.rules.length + ' rule';
      }),
    'POST /api/rollback': ({ log }) =>
      change('rule.rollback', log, () => {
        const p = meta('previous');
        if (!p) fail('Belum ada perubahan untuk dibatalkan');
        const saved = JSON.parse(p),
          rows = Array.isArray(saved) ? saved : saved.rules;
        replace(
          rows,
          Array.isArray(saved) ? (rows.some((r) => r.family === undefined) ? 1 : 2) : 3,
          saved.aliases,
        );
        return rows.length + ' rule';
      }),
  };
  return { handlers, sync, rules, aliases, pending };
}

module.exports = { migrate, repository };
