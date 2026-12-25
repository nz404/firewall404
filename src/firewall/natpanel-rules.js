'use strict';
const net = require('node:net');
// Nama chain dan label adalah identitas persisten untuk deteksi kepemilikan.
const MARK = 'natpanel-managed-v2';
const HOOKS = [
  ['nat', 'PREROUTING', 'NATPANEL_PRE'],
  ['nat', 'POSTROUTING', 'NATPANEL_POST'],
  ['filter', 'FORWARD', 'NATPANEL_FWD'],
  ['filter', 'INPUT', 'NATPANEL_IN'],
];
const fail = (message) => {
  throw new Error(message);
};
const keys = [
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
  'chain',
  'action',
];
const validIP = (ip, v) => !ip.includes('%') && net.isIP(ip) === v;
function port(s) {
  if (!/^\d{1,5}$/.test(s) || +s < 1 || +s > 65535) fail('Port harus 1–65535');
  return String(+s);
}

function sources(s, v) {
  if (!s) return '';
  const items = s.split(',').map((x) => x.trim());
  for (const item of items) {
    const [ip, bits, ...rest] = item.split('/');
    if (
      rest.length ||
      !validIP(ip, v) ||
      (bits !== undefined && (!/^(0|[1-9]\d{0,2})$/.test(bits) || +bits > (v === 4 ? 32 : 128)))
    )
      fail('Alamat atau CIDR IPv' + v + ' tidak valid');
  }
  return [...new Set(items)].join(',');
}

function integer(n, max) {
  if (!Number.isSafeInteger(n) || n < 0 || n > max) fail('Nilai numerik tidak valid');
  return n;
}

function portList(s) {
  if (!s) return '';
  const ranges = s.split(',').map((part) => {
    const pair = part.trim().split('-').map(port);
    if (pair.length > 2 || (pair.length === 2 && +pair[1] <= +pair[0])) fail('Rentang port tidak valid');
    return pair.join('-');
  });
  if (ranges.length > 64) fail('Maksimum 64 rentang port');
  return [...new Set(ranges)].join(',');
}

function aliases(data = []) {
  if (!Array.isArray(data) || data.length > 100) fail('Maksimum 100 alias');
  const map = new Map();
  for (const r of data) {
    if (
      !r ||
      typeof r !== 'object' ||
      typeof r.name !== 'string' ||
      !/^[\w.-]{1,48}$/.test(r.name) ||
      map.has(r.name) ||
      Object.keys(r).some(
        (k) =>
          !['name', 'sources', 'sources6', 'ports'].includes(k) ||
          typeof r[k] !== 'string' ||
          r[k].length > 1000,
      )
    )
      fail('Alias tidak valid atau duplikat');
    const a = {
      sources: sources(r.sources || '', 4),
      sources6: sources(r.sources6 || '', 6),
      ports: portList(r.ports || ''),
    };
    if (!a.sources && !a.sources6 && !a.ports) fail('Alias kosong');
    map.set(r.name, a);
  }
  return map;
}

function resolveAlias(r, map) {
  if (!r || typeof r !== 'object' || Array.isArray(r)) fail('Rule tidak valid');
  const row = { ...r };
  for (const k of ['source_alias', 'port_alias']) {
    const ref = row[k];
    delete row[k];
    if (ref === undefined || ref === '') continue;
    const item = map.get(ref);
    if (!item) fail('Alias tidak ditemukan');
    if (k === 'port_alias') {
      if (!item.ports || row.dport || !['filter', 'dnat', 'redirect'].includes(row.type))
        fail('Alias port tidak sesuai');
      row.dport = item.ports;
    } else {
      if (row.sources || row.sources6) fail('Pilih sumber manual atau alias');
      for (const v of [4, 6]) {
        if (row.family !== 'both' && row.family !== 'ipv' + v) continue;
        const key = v === 4 ? 'sources' : 'sources6';
        if (!item[key]) fail('Alias tidak memiliki sumber IPv' + v);
        row[key] = item[key];
      }
    }
  }
  return row;
}

function active(list, now = Date.now()) {
  return list.filter((r) => r.enabled && r.starts <= now && (!r.expires || r.expires > now));
}

function conflicts(list, listeners = [], protectedPorts = []) {
  const alerts = new Set(),
    claims = [];
  for (const r of list) {
    if (!r.dport || !['dnat', 'redirect', 'filter'].includes(r.type)) continue;
    for (const v of [4, 6]) {
      if (r.family !== 'both' && r.family !== 'ipv' + v) continue;
      for (const proto of r.proto === 'both' ? ['tcp', 'udp'] : [r.proto]) {
        for (const range of r.dport.split(',')) {
          const [lo, hi = lo] = range.split('-').map(Number);
          const hit = (p) => p >= lo && p <= hi;
          const at = `#${r.id || 0} IPv${v} ${proto} ${range}`;
          if (proto === 'tcp' && protectedPorts.some(hit) && r.chain !== 'forward')
            alerts.add(at + ' · management');
          if (r.chain !== 'forward' && listeners.some((l) => l.proto === proto && l.v === v && hit(l.port)))
            alerts.add(at + ' · listen');
          const group = r.type === 'filter' ? r.chain : 'nat';
          for (const q of claims) {
            if (
              q.id !== r.id &&
              q.v === v &&
              q.proto === proto &&
              group === q.group &&
              q.lo <= hi &&
              lo <= q.hi &&
              (!q.iface || !r.in_if || q.iface === r.in_if) &&
              (!q.end || r.starts < q.end) &&
              (!r.expires || q.start < r.expires)
            ) {
              alerts.add(at + ' · #' + q.id);
              break;
            }
          }
          claims.push({ v, proto, id: r.id, lo, hi, group, iface: r.in_if, start: r.starts, end: r.expires });
          if (alerts.size >= 100 || claims.length >= 3000) return [...alerts, '…'];
        }
      }
    }
  }
  return [...alerts];
}

function check(r) {
  if (!r || typeof r !== 'object' || Array.isArray(r)) fail('Rule tidak valid');
  const o = {};
  for (const k of Object.keys(r)) {
    if (['priority', 'rate', 'connections', 'logging', 'starts', 'expires'].includes(k)) continue;
    if (!keys.includes(k) && !['enabled', 'name', 'grp', 'note', 'id'].includes(k))
      fail('Kolom rule tidak dikenal');
    if (k === 'id') {
      if (!Number.isSafeInteger(r.id) || r.id <= 0) fail('ID tidak valid');
      o.id = r.id;
    } else if (k !== 'enabled' && (typeof r[k] !== 'string' || r[k].length > 1000 || r[k].includes('\0')))
      fail('Nilai tidak valid untuk ' + k);
  }
  for (const k of keys) o[k] = r[k] ?? '';
  if (!Object.hasOwn(r, 'family')) {
    o.family = 'ipv4';
    if (o.type === 'dnat' && !o.dest_ip && o.dest_port) o.type = 'redirect';
  }
  if (!['ipv4', 'ipv6', 'both'].includes(o.family)) fail('Keluarga IP tidak valid');
  if (!['dnat', 'redirect', 'snat', 'masquerade', 'filter'].includes(o.type)) fail('Tipe tidak valid');
  if (!['tcp', 'udp', 'both', 'all'].includes(o.proto)) fail('Protokol tidak valid');
  if (![undefined, 0, 1, true, false].includes(r.enabled)) fail('Status rule tidak valid');
  o.enabled = r.enabled === false || r.enabled === 0 ? 0 : 1;
  for (const [k, max] of Object.entries({
    priority: 999999,
    rate: 10000,
    connections: 65535,
    logging: 1,
    starts: 8640000000000000,
    expires: 8640000000000000,
  }))
    o[k] = integer(r[k] === undefined ? (k === 'priority' ? 1000 : 0) : r[k], max);
  if (o.expires && o.starts >= o.expires) fail('Jadwal tidak valid');
  if (o.type !== 'filter' && (o.rate || o.connections || o.action || o.chain))
    fail('Batas dan aksi hanya untuk filter');
  const incoming = ['dnat', 'redirect'].includes(o.type);
  for (const k of ['in_if', 'out_if']) {
    if (o[k] && !/^[a-zA-Z0-9_][\w.@-]{0,14}$/.test(o[k])) fail('Nama interface tidak valid');
  }
  if (o.type === 'filter') {
    if (!['input', 'forward'].includes(o.chain) || !['accept', 'drop', 'reject'].includes(o.action))
      fail('Filter tidak valid');
    if (o.chain === 'input' && o.out_if) fail('INPUT tidak memiliki interface keluar');
    if (o.proto === 'all' && o.dport) fail('Port memerlukan TCP atau UDP');
    if ((o.connections || o.rate) && (o.action !== 'accept' || o.proto === 'all'))
      fail('Batas hanya untuk accept TCP/UDP');
    o.dport = portList(o.dport);
    o.dest_port = '';
  } else if (incoming) {
    o.out_if = '';
    if (o.proto === 'all') fail('DNAT dan redirect hanya untuk TCP/UDP');
    o.dport = portList(o.dport);
    if (!o.dport || (o.dest_port && /[-,]/.test(o.dport)))
      fail('Rentang port tidak valid atau dipetakan ke satu port');
    if (o.dest_port) o.dest_port = port(o.dest_port);
    if (o.type === 'redirect' && !o.dest_port) fail('Port lokal wajib');
  } else {
    if (!o.out_if) fail('Interface keluar wajib');
    o.in_if = o.dport = o.dest_port = '';
  }
  for (const v of [4, 6]) {
    const suffix = v === 4 ? '' : '6',
      src = 'sources' + suffix,
      dest = 'dest_ip' + suffix,
      snat = 'to_source' + suffix;
    if (o.family !== 'both' && o.family !== 'ipv' + v) {
      if (o[src] || o[dest] || o[snat]) fail('Alamat di luar keluarga rule');
      continue;
    }
    o[src] = sources(o[src], v);
    if (o.type === 'dnat') {
      const endpoint = v === 6 && /^\[([a-fA-F0-9:.]+)\]:(\d{1,5})$/.exec(o[dest]);
      if (endpoint) {
        const p = port(endpoint[2]);
        if ((o.dest_port && o.dest_port !== p) || /[-,]/.test(o.dport)) fail('Port tujuan tidak konsisten');
        o[dest] = endpoint[1];
        o.dest_port = p;
      }
      if (!validIP(o[dest], v)) fail('IP tujuan IPv' + v + ' tidak valid');
    } else o[dest] = '';
    if (o.type === 'snat') {
      if (!validIP(o[snat], v)) fail('IP SNAT IPv' + v + ' tidak valid');
    } else o[snat] = '';
  }
  return o;
}

function normalize(list, groups = []) {
  if (!Array.isArray(list) || list.length > 500) fail('Maksimum 500 rule');
  const map = aliases(groups),
    ids = new Set();
  let expansion = 0;
  return list
    .map((r) => {
      const o = check(resolveAlias(r, map));
      if (o.id && ids.has(o.id)) fail('ID rule duplikat');
      if (o.id) ids.add(o.id);
      expansion +=
        o.dport.split(',').length *
        (o.sources.split(',').length + o.sources6.split(',').length) *
        (o.proto === 'both' ? 2 : 1);
      if (expansion > 30000) fail('Terlalu banyak kombinasi sumber dan port');
      return o;
    })
    .filter((r) => r.enabled)
    .sort((a, b) => a.priority - b.priority);
}

function family(list, v) {
  const s = v === 4 ? '' : '6';
  return list
    .filter((r) => r.family === 'both' || r.family === 'ipv' + v)
    .map((r) => ({
      ...r,
      sources: r['sources' + s],
      dest_ip: r['dest_ip' + s],
      to_source: r['to_source' + s],
    }));
}

function build(list, v, nft, protectedPorts = [22, 8080]) {
  const pre = [],
    post = [],
    derived = [],
    input = [],
    forward = [],
    ip = v === 4 ? 'ip' : 'ip6';
  const tag = (r) => (r.id ? MARK + '-' + r.id : MARK);
  // Simpan penanda terpisah dari teks perintah sampai tahap rendering.
  function emitLog(rows, r, match) {
    const label = 'NP-' + (r.id || 0);
    if (r.logging)
      rows.push(
        match +
          (nft
            ? `limit rate 5/second log prefix "${label} "`
            : `-m limit --limit 5/second -j LOG --log-prefix "${label} "`),
      );
  }

  function emitVerdict(rows, r, match, verdict) {
    rows.push(tag(r) + '|' + match + (nft ? 'counter ' : '-j ') + verdict);
  }

  function emitFilter(rows, r, match) {
    emitLog(rows, r, match);
    if (r.connections) {
      const over = nft
        ? `ct state new ct count over ${r.connections} `
        : `-m conntrack --ctstate NEW -m connlimit --connlimit-above ${r.connections} --connlimit-mask 0 `;
      // ct count adalah ekspresi stateful, evaluasi sekali saja.
      rows.push(tag(r) + '|' + match + over + (nft ? 'counter drop' : '-j DROP'));
    }
    if (r.rate) {
      if (nft)
        rows.push(
          tag(r) + '|' + match + `limit rate over ${r.rate}/second burst ${r.rate} packets counter drop`,
        );
      else {
        rows.push(
          tag(r) + '|' + match + `-m limit --limit ${r.rate}/second --limit-burst ${r.rate} -j ACCEPT`,
        );
        rows.push(tag(r) + '|' + match + '-j DROP');
        return;
      }
    }
    emitVerdict(rows, r, match, nft ? r.action : r.action.toUpperCase());
  }

  function emitIncoming(r, { incomingIf, src, service, proto, protocol, range }) {
    const dest = r.dest_ip;
    const port = r.dest_port || range;
    const match =
      incomingIf + (nft ? 'fib daddr type local ' + src : src + '-m addrtype --dst-type LOCAL ') + service;
    emitLog(pre, r, match);
    if (!dest) {
      emitVerdict(pre, r, match, nft ? `redirect to :${port}` : `REDIRECT --to-ports ${port}`);
      return;
    }
    const address = v === 6 ? `[${dest}]` : dest;
    const target = r.dest_port ? `${address}:${port}` : dest;
    emitVerdict(pre, r, match, nft ? `dnat to ${target}` : `DNAT --to-destination ${target}`);
    const forwardMatch = nft
      ? `ct status dnat ${ip} daddr ${dest} ${protocol} dport ${port} ct original proto-dst ${range} accept`
      : `-d ${dest} ${proto}--dport ${port.replace('-', ':')} -m conntrack --ctstate DNAT --ctorigdstport ${range.replace('-', ':')} -j ACCEPT`;
    derived.push(incomingIf + src + forwardMatch);
  }

  function emitOutgoing(r, { outgoingIf, src, proto, protocol }) {
    const excludeIcmp = protocol === 'all' && v === 6;
    const transport = excludeIcmp ? (nft ? 'meta l4proto != ipv6-icmp ' : '! -p ipv6-icmp ') : proto;
    const match = outgoingIf + src + transport;
    emitLog(post, r, match);
    if (r.type === 'snat') {
      emitVerdict(post, r, match, (nft ? 'snat to ' : 'SNAT --to-source ') + r.to_source);
    } else {
      emitVerdict(post, r, match, nft ? 'masquerade' : 'MASQUERADE');
    }
    if (src) derived.push(match + (nft ? 'accept' : '-j ACCEPT'));
  }

  for (const r of family(list, v)) {
    const protocols = r.proto === 'both' ? ['tcp', 'udp'] : [r.proto];
    const incomingIf = !r.in_if ? '' : nft ? `iifname "${r.in_if}" ` : `-i ${r.in_if} `;
    const outgoingIf = !r.out_if ? '' : nft ? `oifname "${r.out_if}" ` : `-o ${r.out_if} `;
    const sources = r.sources.split(',');
    for (const protocol of protocols) {
      const proto = protocol === 'all' ? '' : nft ? `meta l4proto ${protocol} ` : `-p ${protocol} `;
      for (const range of r.dport.split(',')) {
        const service = !range
          ? proto
          : nft
            ? `${protocol} dport ${range} `
            : `${proto}--dport ${range.replace('-', ':')} `;
        for (const source of sources) {
          const src = !source ? '' : nft ? `${ip} saddr ${source} ` : `-s ${source} `;
          if (r.type === 'filter') {
            emitFilter(r.chain === 'input' ? input : forward, r, incomingIf + outgoingIf + src + service);
          } else if (r.type === 'dnat' || r.type === 'redirect') {
            emitIncoming(r, { incomingIf, src, service, proto, protocol, range });
          } else {
            emitOutgoing(r, { outgoingIf, src, proto, protocol });
          }
        }
      }
    }
  }

  // Aturan akses manajemen mendahului aturan pengguna. Izin turunan NAT ditempatkan setelah filter FORWARD.
  if (pre.length)
    for (const port of protectedPorts)
      pre.unshift(nft ? `tcp dport ${port} return` : `-p tcp --dport ${port} -j RETURN`);
  if (input.length) {
    for (const port of protectedPorts)
      input.unshift(nft ? `tcp dport ${port} accept` : `-p tcp --dport ${port} -j ACCEPT`);
    input.unshift(nft ? 'iifname "lo" accept' : '-i lo -j ACCEPT');
  }
  for (const rows of [input, forward]) {
    if (rows.length && v === 6)
      rows.unshift(nft ? 'meta l4proto ipv6-icmp accept' : '-p ipv6-icmp -j ACCEPT');
  }
  forward.push(...derived);
  for (const rows of [input, forward]) {
    if (rows.length)
      rows.unshift(
        nft ? 'ct state established,related accept' : '-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT',
      );
  }
  return [pre, post, forward, input];
}

function render(row, nft) {
  const [label, text] = row.includes('|') ? row.split('|') : [MARK, row];
  return nft ? `${text} comment "${label}"` : `-m comment --comment ${label} ${text}`;
}

function nftScript(list, v, exists, ports) {
  const name = (v === 4 ? 'ip' : 'ip6') + ' natpanel';
  const rules = build(list, v, true, ports);
  let script = exists ? `delete table ${name}\n` : '';
  if (!rules.some((rows) => rows.length)) return script;
  const chain = (i, n, h) =>
    ` chain ${n} {\n  type ${h}; policy accept;\n  counter comment "${MARK}"\n` +
    rules[i].map((row) => '  ' + render(row, true) + '\n').join('') +
    ' }\n';
  return (
    script +
    `table ${name} {\n` +
    chain(0, 'prerouting', 'nat hook prerouting priority dstnat') +
    chain(1, 'postrouting', 'nat hook postrouting priority srcnat') +
    chain(2, 'forward', 'filter hook forward priority filter') +
    chain(3, 'input', 'filter hook input priority filter') +
    '}\n'
  );
}

function xtScript(list, v, targets, ports) {
  const rules = build(list, v, false, ports);
  return ['nat', 'filter']
    .map((table) => {
      const declarations = [],
        body = [];
      HOOKS.forEach(([t], i) => {
        if (table !== t || !rules[i].length) return;
        const chain = targets[i];
        declarations.push(`:${chain} - [0:0]`);
        for (const row of rules[i]) body.push(`-A ${chain} ${render(row, false)}`);
      });
      return body.length ? ['*' + table, ...declarations, ...body, 'COMMIT', ''].join('\n') : '';
    })
    .join('');
}

module.exports = { MARK, HOOKS, fail, normalize, nftScript, xtScript, family, build, active, conflicts };
