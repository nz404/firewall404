'use strict';

// Inventaris dibaca dari kernel. Browser hanya memilih sidik jari dan nilai formulir.
// Handle, nama objek, ekspresi, dan urutan diambil ulang di helper root.
const { createHash } = require('node:crypto');
const { isIP } = require('node:net');
const { isDeepStrictEqual } = require('node:util');
const { fail } = require('./natpanel-rules.js');

const only = (obj, keys) =>
  !!obj && typeof obj === 'object' && !Array.isArray(obj) && Object.keys(obj).every((k) => keys.includes(k));
const port = (n) => Number.isInteger(n) && n > 0 && n <= 65535;
const address = (s, v) => typeof s === 'string' && !s.includes('%') && isIP(s) === v;
const digest = (obj) => createHash('sha256').update(JSON.stringify(obj)).digest('hex');
const backend = 'nf_tables';
const reserved = /docker|^br-[a-f0-9]{12}$|ufw|firewalld|natpanel|kube-|cni-|podman|fail2ban|f2b-/i;

function withoutHits(rule) {
  return { ...rule, expr: rule.expr.map((e) => e.counter ? { counter: null } : e) };
}

// Bentuk yang tidak dikenal selalu hanya-baca. Pertahankan semua syarat awal,
// termasuk urutan match, interface dan alamat. Hanya satu dport eksplisit.
function decode(chain, rule, ports) {
  const { family, table, name, hook, type } = chain;
  const filter = table === 'filter' && ['INPUT', 'FORWARD'].includes(name);
  const nat = table === 'nat' && name === 'PREROUTING';
  const v = family === 'ip' ? 4 : 6;
  if (
    !['ip', 'ip6'].includes(family) || !(filter || nat) || type !== table ||
    hook !== name.toLowerCase() || chain.comment || rule.comment ||
    !Number.isSafeInteger(rule.handle) || rule.handle < 1 ||
    !only(rule, ['family', 'table', 'chain', 'handle', 'expr', 'comment']) ||
    !Array.isArray(rule.expr) || rule.expr.length < 3
  ) return null;
  const end = rule.expr.at(-1);
  const action = Object.keys(end)[0];
  if (!only(end, [action])) return null;
  const counter = rule.expr.at(-2);
  if (!only(counter, ['counter']) || !only(counter.counter, ['packets', 'bytes'])) return null;
  if (![counter.counter.packets, counter.counter.bytes].every((n) => Number.isSafeInteger(n) && n >= 0))
    return null;

  let protocol, dport, at, declared;
  for (const [i, e] of rule.expr.slice(0, -2).entries()) {
    const m = e.match;
    if (!only(e, ['match']) || !only(m, ['op', 'left', 'right']) || m.op !== '==') return null;
    const { left, right } = m;
    const meta = only(left, ['meta']) && only(left.meta, ['key']) && left.meta.key;
    const p = only(left, ['payload']) && only(left.payload, ['protocol', 'field']) && left.payload;
    if (['iifname', 'oifname'].includes(meta)) {
      if (typeof right !== 'string' || !/^[\w.@-]{1,15}$/.test(right) || reserved.test(right)) return null;
    } else if (meta === 'l4proto' ||
        (p.protocol === family && p.field === (v === 4 ? 'protocol' : 'nexthdr'))) {
      if (declared || !['tcp', 'udp', 6, 17].includes(right)) return null;
      declared = [6, 'tcp'].includes(right) ? 'tcp' : 'udp';
    } else if (p.protocol === family && ['saddr', 'daddr'].includes(p.field)) {
      const prefix = only(right, ['prefix']) && right.prefix;
      if (!address(right, v) && !(only(prefix, ['addr', 'len']) && address(prefix.addr, v) &&
          Number.isInteger(prefix.len) && prefix.len > 0 && prefix.len <= (v === 4 ? 32 : 128))) return null;
    } else if (['tcp', 'udp'].includes(p.protocol) && p.field === 'dport') {
      if (dport || !port(right) || ports.includes(right)) return null;
      protocol = p.protocol;
      dport = right;
      at = i;
    } else return null;
  }
  if (!dport || (declared && declared !== protocol)) return null;
  const fields = { port: dport, action };
  const target = end[action];
  if (filter) {
    if (!['accept', 'drop'].includes(action) || target !== null) return null;
  } else {
    if (!['dnat', 'redirect'].includes(action) || !only(target, ['addr', 'port', 'family'])) return null;
    if (target.family !== undefined && target.family !== family) return null;
    if (action === 'dnat') {
      if (!address(target.addr, v)) return null;
      fields.addr = target.addr;
    } else if (target.addr !== undefined || !port(target.port)) return null;
    if (target.port !== undefined) {
      if (!port(target.port) || ports.includes(target.port)) return null;
      fields.targetPort = target.port;
    }
  }
  return { at, protocol, fields };
}

function buildReplacement(item, edit, ports) {
  const { rule, parsed } = item;
  const { at, fields } = parsed;
  if (!only(edit, ['token', ...Object.keys(fields)]) || !port(edit.port) || ports.includes(edit.port))
    fail('Kolom atau port tidak diizinkan');
  const next = structuredClone(rule);
  next.expr[at].match.right = edit.port;
  if (['accept', 'drop'].includes(fields.action)) {
    if (!['accept', 'drop'].includes(edit.action)) fail('Aksi filter tidak valid');
    next.expr[next.expr.length - 1] = { [edit.action]: null };
  } else {
    if (edit.action !== fields.action) fail('Jenis NAT tidak boleh berubah');
    const target = next.expr.at(-1)[fields.action];
    if (fields.addr) {
      if (!address(edit.addr, rule.family === 'ip' ? 4 : 6)) fail('Alamat tujuan NAT tidak valid');
      // Kernel mengembalikan IPv6 dalam bentuk terkompresi saat verifikasi.
      target.addr = rule.family === 'ip6'
        ? new URL('http://[' + edit.addr + ']/').hostname.slice(1, -1)
        : edit.addr;
    }
    if (fields.targetPort) target.port = edit.targetPort;
  }
  if (!decode(item.chain, next, ports)) fail('Tujuan NAT tidak valid atau port dilindungi');
  if (isDeepStrictEqual(next, rule)) fail('Rule belum berubah');
  return next;
}

function groups(run) {
  const { nftables } = JSON.parse(run('nft', ['-j', '-a', '-n', 'list', 'ruleset']));
  const map = new Map();
  const key = (r) => JSON.stringify([r.family, r.table, r.chain ?? r.name]);
  for (const { chain } of nftables) {
    if (chain) map.set(key(chain), { chain, rules: [] });
  }
  for (const { rule } of nftables) {
    if (!rule) continue;
    const group = map.get(key(rule));
    if (!group) fail('Chain Linux tidak lengkap');
    group.rules.push(rule);
  }
  return [...map.values()];
}

function candidates(run, boot, ports) {
  return groups(run).map(({ chain, rules }) => {
    const signature = digest([boot, chain, rules.map(withoutHits)]);
    const items = rules.map((rule, i) => {
      const parsed = decode(chain, rule, ports);
      const token = parsed ? digest([signature, i]) : null;
      return { chain, rule, parsed, token, number: i + 1 };
    });
    return { chain, items };
  });
}

// Legacy memiliki namespace tersendiri dan tidak mendukung transaksi nft.
function legacy(text, family) {
  const chains = [];
  let table;
  for (const line of text.split('\n')) {
    if (line.startsWith('*')) table = line.slice(1);
    const def = /^:(\S+) (\S+)/.exec(line);
    if (def) chains.push({ family, table, name: def[1], policy: def[2], backend: 'legacy', rules: [] });
    const row = /^\[(\d+):(\d+)\] -A (\S+) (.+)$/.exec(line);
    if (!row) continue;
    const chain = chains.find((c) => c.table === table && c.name === row[3]);
    if (!chain) fail('Snapshot legacy tidak lengkap');
    chain.rules.push({ number: chain.rules.length + 1, packets: row[1], bytes: row[2], raw: row[4] });
  }
  return chains;
}

function inventory(run, read, boot, ports) {
  const chains = candidates(run, boot, ports).map(({ chain, items }) => ({
    family: chain.family, table: chain.table, name: chain.name, hook: chain.hook,
    priority: chain.prio, policy: chain.policy, backend,
    rules: items.map(({ number, rule, parsed, token }) => {
      const counter = rule.expr.find((e) => e.counter)?.counter;
      return {
        number, handle: rule.handle, comment: rule.comment, expr: rule.expr,
        packets: counter?.packets, bytes: counter?.bytes,
        edit: parsed ? { token, ...parsed.fields } : null,
      };
    }),
  }));
  const warnings = [];
  for (const [family, tool] of [['ip', 'iptables'], ['ip6', 'ip6tables']]) {
    if (!read('/proc/net/' + (family === 'ip' ? 'ip' : 'ip6') + '_tables_names')?.trim()) continue;
    try {
      chains.push(...legacy(run(tool + '-legacy-save', ['-c']), family));
    } catch {
      warnings.push(tool + '-legacy-save');
    }
  }
  const result = { chains, warnings };
  if (Buffer.byteLength(JSON.stringify(result)) > 32 * 1024 * 1024) fail('Inventaris Linux terlalu besar');
  return result;
}

function locate(run, boot, ports, edit) {
  if (typeof edit?.token !== 'string' || !/^[a-f0-9]{64}$/.test(edit.token)) fail('Pilihan rule tidak valid');
  for (const group of candidates(run, boot, ports)) {
    const item = group.items.find((r) => r.token === edit.token);
    if (item) return item;
  }
  fail('Rule Linux berubah atau dilindungi. Muat ulang daftar.');
}

function replace(run, rule, test = false) {
  const message = JSON.stringify({ nftables: [{ replace: { rule } }] });
  run('nft', test ? ['-j', '-c', '-f', '-'] : ['-j', '-f', '-'], message);
}

function prepare(run, boot, ports, edit) {
  const item = locate(run, boot, ports, edit);
  const before = item.rule;
  const after = buildReplacement(item, edit, ports);
  replace(run, after, true);
  const { family, table, chain, handle } = before;
  const audit = { family, table, chain, handle, number: item.number, protocol: item.parsed.protocol,
    before: item.parsed.fields, after: decode(item.chain, after, ports).fields };
  return { boot, before, after, audit };
}

function commit(run, boot, ports, edit, beforeWrite) {
  // Periksa lagi setelah fsync jurnal. Jangan pernah menargetkan nomor baris.
  const item = locate(run, boot, ports, edit);
  const rule = buildReplacement(item, edit, ports);
  beforeWrite();
  replace(run, rule);
}

function verify(run, boot, journal, undo = false) {
  const { before, after } = journal;
  if (journal.boot !== boot) {
    if (undo) return; // Handle hanya bermakna pada boot asal.
    fail('Server telah direstart');
  }
  const group = groups(run).find(({ chain: c }) =>
    c.family === before.family && c.table === before.table && c.name === before.chain);
  const current = group?.rules.find((r) => r.handle === before.handle);
  const same = (rule) => current && isDeepStrictEqual(withoutHits(current), withoutHits(structuredClone(rule)));
  if (undo && same(before)) return;
  if (!same(after)) fail('Rule Linux berubah di luar panel. Periksa jurnal sebelum melanjutkan.');
  if (!undo) return;
  if (!decode(group.chain, before, [])) fail('Jurnal rule Linux tidak valid');
  const rollback = structuredClone(before);
  rollback.expr[rollback.expr.length - 2] = current.expr.at(-2);
  replace(run, rollback);
}

module.exports = { inventory, prepare, commit, verify };
