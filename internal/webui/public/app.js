'use strict';
const $ = (id) => document.getElementById(id),
  ruleEditor = $('editor');
let csrf = '',
  state = { rules: [] },
  me = {},
  expiry,
  settingsOpen = false,
  linuxOpen = false,
  netOpen = false,
  pane = 'account';
const admin = () => me.role === 'admin';

let noticeTimer;
function notify(message, transient = false) {
  clearTimeout(noticeTimer);
  $('msg').textContent = message;
  if (transient) noticeTimer = setTimeout(() => notify(''), 4000);
}
async function api(url, body) {
  const r = await fetch(
    '/api/' + url,
    body === undefined
      ? {}
      : {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
          body: JSON.stringify(body),
        },
  );
  const d = (await r.json()) ?? {};
  if (!r.ok) {
    if (r.status === 401 && url !== 'login') {
      if (csrf) location.reload();
      else show(false);
    }
    const error = new Error(tr(d.error));
    error.endpoint = url;
    error.status = r.status;
    throw error;
  }
  if (d.warning) notify(tr(d.warning));
  if (d.signedOut) location.reload();
  return d;
}
const show = (on) => {
  $('app').hidden = !on;
  $('login').hidden = on;
};
const run = (fn) => async (e) => {
  e?.preventDefault();
  notify('');
  $('loginError').textContent = '';
  try {
    await fn(e);
  } catch (x) {
    if ($('login').hidden) notify(x.message);
    else $('loginError').textContent = x.message;
  }
};
const el = (tag, text) => Object.assign(document.createElement(tag), { textContent: text });
const action = (label, fn, danger = false) => {
  const button = el('button', label);
  button.type = 'button';
  button.onclick = run(fn);
  if (danger) button.className = 'danger';
  return button;
};

// Tenggat konfirmasi dan perubahan firewall.
let alarm, localDeadline;
const localTime = (ms) => {
  if (!ms) return '';
  const d = new Date(ms);
  return new Date(ms - d.getTimezoneOffset() * 60000).toISOString().slice(0, 19);
};

function readRuleForm() {
  const data = Object.fromEntries(new FormData(ruleEditor));
  data.id = Number(data.id) || undefined;
  data.enabled = ruleEditor.elements.enabled.checked;
  data.logging = Number(data.logging);
  for (const k of ['priority', 'rate', 'connections']) data[k] = Number(data[k] || 0);
  for (const k of ['starts', 'expires']) data[k] = data[k] ? new Date(data[k]).getTime() : 0;
  return data;
}

function pending() {
  clearInterval(alarm);
  $('pending').hidden = !state.deadline;
  $('confirm').hidden = $('revert').hidden = !state.canConfirm;
  if (!state.deadline) return;
  $('pendingHelp').textContent = state.canConfirm
    ? tr('Uji koneksi baru sebelum konfirmasi. Tanpa konfirmasi, perubahan akan dibatalkan otomatis.',
      'Test a new connection before confirming. Unconfirmed changes roll back automatically.')
    : tr('Hanya sesi yang menerapkan perubahan dapat mengonfirmasi.', 'Only the original session can confirm.');
  localDeadline = performance.now() + state.deadline - state.now;
  function tick() {
    const seconds = Math.max(0, Math.ceil((localDeadline - performance.now()) / 1000));
    $('countdown').textContent = tr('Konfirmasi perubahan', 'Confirm changes') + ' · ' + seconds + ' s';
    if (!seconds) {
      clearInterval(alarm);
      if ($('auth').open) $('auth').close();
      run(load)();
    }
  }
  alarm = setInterval(tick, 300);
  tick();
}
for (const [id, route] of [
  ['confirm', 'confirm'],
  ['revert', 'cancel'],
]) {
  $(id).onclick = run(async () => {
    try {
      await secure(route, { revision: state.revision }, $(id).textContent);
    } finally {
      await load();
    }
  });
}
$('refreshRules').onclick = run(load);
const describe = (warnings) =>
  (warnings || [])
    .map((w) =>
      w
        .replace('management', tr('port dilindungi', 'protected port'))
        .replace('listen', tr('service lokal', 'local listener')),
    )
    .join('\n');
function aliasView() {
  const aliases = state.aliases || [],
    editor = $('aliasEditor');
  editor.reset();
  for (const k of ['source_alias', 'port_alias']) {
    const choices = aliases.filter((a) => (k === 'source_alias' ? a.sources || a.sources6 : a.ports));
    ruleEditor.elements[k].replaceChildren(
      new Option(tr('Manual', 'Manual'), ''),
      ...choices.map((a) => new Option(a.name, a.name)),
    );
  }
  $('aliasHeading').textContent = tr('Alias IP dan port', 'IP and port aliases') + ' · ' + aliases.length;
  $('aliasHint').textContent = tr('Gunakan alias untuk memakai ulang sumber atau port di beberapa rule.',
    'Reuse sources or ports across multiple rules.');
  $('aliasEmpty').hidden = !!aliases.length;
  $('aliasEmpty').textContent = tr('Belum ada alias.', 'No aliases yet.');
  $('aliasList').replaceChildren(
    ...aliases.map((a) => {
      const row = el('li', ''),
        info = el('div', '');
      info.append(
        el('strong', a.name),
        el('small', [a.sources, a.sources6, a.ports].filter(Boolean).join(' · ')),
      );
      row.append(info);
      if (admin())
        row.append(
          action('Edit', () => {
            for (const [k, v] of Object.entries(a)) editor.elements[k].value = v;
            editor.elements.name.readOnly = true;
            editor.elements.sources.focus();
          }),
          action(
            tr('Hapus', 'Delete'),
            async () => {
              await secure(
                'aliases',
                { operation: 'delete', name: a.name },
                tr('Hapus alias', 'Delete alias') + ' · ' + a.name,
              );
              await load();
            },
            true,
          ),
        );
      return row;
    }),
  );
  $('ports').textContent = (state.protectedPorts || []).join(', ') || '—';
  $('conflict').hidden = !state.warnings?.length;
  $('conflictSummary').textContent =
    tr('Potensi konflik port', 'Potential port conflicts') + ' · ' + (state.warnings || []).length;
  $('warnings').textContent = describe(state.warnings);
}
$('aliasEditor').onreset = (e) => {
  e.target.elements.name.readOnly = false;
};
$('aliasEditor').onsubmit = run(async (e) => {
  const data = fields(e.target);
  data.operation = e.target.elements.name.readOnly ? 'update' : 'create';
  await secure('aliases', data, tr('Simpan alias') + ' · ' + data.name);
  await load();
});
const templates = {
  web: ['Web', 'tcp', '80,443'],
  ssh: ['SSH', 'tcp', '22'],
  wg: ['WireGuard', 'udp', '51820'],
  rdp: ['RDP', 'both', '3389'],
};
for (const button of document.querySelectorAll('[data-quick]'))
  button.onclick = () => {
    const [name, proto, dport] = templates[button.dataset.quick];
    openRuleEditor({
      name,
      type: 'filter',
      family: 'both',
      chain: 'input',
      action: 'accept',
      proto,
      dport,
      enabled: true,
    });
  };
function ruleStatus(rule, now) {
  if (!rule.enabled) return 'off';
  if (rule.expires && rule.expires <= now) return 'expired';
  if (rule.starts > now) return 'planned';
  return 'active';
}

function detailsFor(r) {
  const count = state.counters?.[r.id];
  const stats = state.counters ? `${count?.packets || 0} hit · ${count?.bytes || 0} B` : '—';
  const date = (ms) => new Date(ms).toLocaleString(language === 'en' ? 'en-GB' : 'id-ID');
  return [
    `#${r.id}`,
    tr('Prioritas', 'Priority') + ' ' + r.priority,
    r.starts ? tr('Mulai', 'Starts') + ' ' + date(r.starts) : '',
    r.expires ? tr('Berakhir', 'Ends') + ' ' + date(r.expires) : '',
    r.rate ? r.rate + '/s' : '',
    r.connections ? tr('koneksi', 'connections') + ' ' + r.connections : '',
    r.logging ? 'LOG' : '',
    stats,
  ]
    .filter(Boolean)
    .join(' · ');
}

async function load() {
  me = await api('me');
  csrf = me.csrf;
  clearTimeout(expiry);
  expiry = setTimeout(() => location.reload(), Math.max(1000, me.remainingMs));
  appearance(me.lang, me.theme);
  show(true);
  $('avatar').textContent = me.user.charAt(0).toUpperCase();
  $('identity').replaceChildren(el('strong', me.user), el('small', me.role));
  for (const el of document.querySelectorAll('[data-admin]')) el.hidden = !admin();
  state = await api('state');
  $('geoCredit').hidden = !state.zones?.geoip;
  $('publicWarning').hidden = !state.openPanel;
  $('safeWarning').hidden = !state.paused;
  $('safeWarning').textContent = tr('Rule Firewall 404 dijeda. Aktifkan kembali melalui firewall404-safe.', 'Firewall 404 rules are paused. Resume them with firewall404-safe.');
  panelNav.sync();
  renderNetworkStatus();
  ruleEditor.hidden = true;
  pending();
  aliasView();
  draw();
  if (netOpen) await refreshNetwork();
  if (settingsOpen) await settings();
  if (linuxOpen && admin()) await refreshLinux();
  panelNav.focusTarget();
}

function renderNetworkStatus() {
  const flag = (on) => (on ? tr('aktif', 'on') : tr('mati', 'off'));
  const backend = state.backend === 'nft' ? 'nftables' : state.backend;
  const ipv6 = state.ipv6Available ? flag(state.ipForward6) : tr('tidak tersedia', 'unavailable');
  const journal =
    state.pending && !state.deadline ? tr('Jurnal menunggu pemulihan', 'Journal recovery pending') : '';
  $('info').hidden = !journal;
  $('info').textContent = journal;
  $('netStatus').textContent = [backend, 'Forwarding IPv4 ' + flag(state.ipForward), 'IPv6 ' + ipv6, journal]
    .filter(Boolean)
    .join(' · ');
  $('engine').textContent = backend;
  for (const [id, family, enabled, managed] of [
    ['ipf', 'IPv4', state.ipForward, state.managed4],
    ['ipf6', 'IPv6', state.ipForward6, state.managed6],
  ]) {
    const button = $(id);
    button.hidden = !admin() || (id === 'ipf6' && !state.ipv6Available);
    button.disabled = state.pending || (enabled && managed);
    button.textContent = family + ' · ' + (enabled && managed
      ? tr('Permanen', 'Persistent')
      : enabled ? tr('Permanenkan', 'Make persistent') : tr('Aktifkan', 'Enable'));
  }
  $('forwarding').replaceChildren(
    ...[
      ['IPv4', state.ipForward, flag(state.ipForward)],
      ['IPv6', state.ipv6Available && state.ipForward6, ipv6],
    ].map(([name, on, label]) => {
      const item = el('span', name);
      item.className = on ? 'on' : '';
      item.append(el('small', label));
      return item;
    }),
  );
  for (const n of ['in_if', 'out_if'])
    ruleEditor.elements[n].replaceChildren(
      new Option(n === 'in_if' ? tr('Semua', 'All') : tr('Pilih interface', 'Select interface'), ''),
      ...state.interfaces.map((i) => new Option(i)),
    );
}

function ruleDescription(r, v) {
  const suffix = v === 6 ? '6' : '';
  const src = r.source_alias
    ? '@' + r.source_alias
    : r['sources' + suffix] || tr('semua sumber', 'all sources');
  const addr = r['dest_ip' + suffix];
  const dest = v === 6 && addr ? `[${addr}]` : addr;
  const dport = r.port_alias ? '@' + r.port_alias : r.dport;
  if (r.type === 'filter') {
    const interfaces = r.in_if || r.out_if ? ' · ' + (r.in_if || '*') + ' / ' + (r.out_if || '*') : '';
    return `IPv${v} ${r.chain.toUpperCase()} ${r.action.toUpperCase()} ${r.proto.toUpperCase()} ${src} → ${dport || '*'}${interfaces}`;
  }
  const port = r.dest_port || dport;
  const target =
    r.type === 'redirect'
      ? `${tr('lokal', 'local')}:${port}`
      : r.type === 'dnat'
        ? `${dest}:${port}`
        : `${r.out_if} ${r['to_source' + suffix] || ''}`;
  const from = ['dnat', 'redirect'].includes(r.type) ? `${r.in_if || '*'} :${dport}` : '';
  return `IPv${v} ${r.type} ${r.proto} ${src} ${from} → ${target}`;
}

function renderRule(r, searching, status) {
  const li = el('li'),
    info = el('div');
  li.className = r.enabled ? '' : 'off';
  const title = el('div', '');
  title.className = 'ruleTitle';
  const badge = el('span', $('statusFilter').querySelector('option[value="' + status + '"]').textContent);
  badge.className = 'badge ' + status;
  const kind = el('span', (r.type === 'filter' ? r.action : r.type).toUpperCase());
  kind.className = 'ruleKind';
  title.append(kind, el('strong', (r.grp ? r.grp + ' / ' : '') + r.name), badge);
  info.append(title);
  for (const v of [4, 6]) {
    if (r.family !== 'both' && r.family !== 'ipv' + v) continue;
    info.append(el('code', ruleDescription(r, v)));
  }
  const metrics = el('small', detailsFor(r));
  metrics.className = 'stat';
  info.append(el('small', r.note), metrics);
  li.append(info);
  const controls = el('div', '');
  controls.className = 'actions';
  if (admin()) li.append(controls);
  if (admin() && !searching) {
    for (const [direction, symbol] of [
      ['up', '↑'],
      ['down', '↓'],
    ]) {
      const move = action(symbol, async () => {
        await secure(
          'move',
          { id: r.id, direction, revision: state.revision },
          tr('Ubah prioritas', 'Reorder rule') + ' · ' + r.name,
        );
        await load();
      });
      move.title = direction === 'up' ? tr('Naik', 'Move up') : tr('Turun', 'Move down');
      move.disabled = (direction === 'up' ? state.rules[0] : state.rules.at(-1)) === r;
      move.setAttribute('aria-label', move.title);
      controls.append(move);
    }
  }
  if (admin())
    controls.append(
      action(r.enabled ? tr('Nonaktifkan', 'Disable') : tr('Aktifkan', 'Enable'), async () => {
        await secure(
          'rules',
          { ...r, enabled: !r.enabled, previewRevision: state.revision },
          tr('Ubah status rule', 'Change rule status') + ' · ' + r.name,
        );
        await load();
      }),
      action('Edit', () => openRuleEditor(r)),
      action(tr('Hapus', 'Delete'), async () => {
        await secure('delete', { id: r.id }, tr('Hapus rule', 'Delete rule') + ' · ' + r.name);
        await load();
      }),
    );
  return li;
}

function draw() {
  const search = $('find').value.toLowerCase();
  const status = $('statusFilter').value;
  const now = Date.now();
  const rows = state.rules.filter(panelNav.includesRule).map((rule) => ({ rule, status: ruleStatus(rule, now) }));
  const active = rows.filter((row) => row.status === 'active').length;
  $('activeCount').replaceChildren(document.createTextNode(String(active)), el('small', ' / ' + rows.length));
  const items = rows
    .filter((row) => status === 'all' || status === row.status)
    .filter(({ rule }) => (rule.name + ' ' + rule.grp).toLowerCase().includes(search))
    .map((row) => renderRule(row.rule, panelNav.filtered() || Boolean(search) || status !== 'all', row.status));
  $('resultCount').textContent = items.length;
  if (!items.length) {
    const canClear = rows.length || panelNav.filtered();
    const empty = el('li', '');
    empty.className = 'empty';
    const icon = (
      canClear ? $('find').previousElementSibling : document.querySelector('.tile .icon')
    ).cloneNode(true);
    empty.append(
      icon,
      el(
        'strong',
        canClear
          ? tr('Tidak ada rule yang cocok.', 'No matching rules.')
          : tr('Belum ada rule', 'No rules yet'),
      ),
    );
    if (canClear)
      empty.append(
        action(tr('Hapus filter', 'Clear filters'), () => {
          $('find').value = '';
          $('statusFilter').value = 'all';
          $('scheduledOnly').setAttribute('aria-pressed', 'false');
          $('ruleTypeFilter').value = 'all';
          $('ruleTypeFilter').onchange();
        }),
      );
    else if (admin() && !panelNav.filtered())
      empty.append(
        el(
          'small',
          tr('Pilih template cepat atau tambah rule baru.', 'Choose a quick template or add a new rule.'),
        ),
      );
    items.push(empty);
  }
  $('list').replaceChildren(...items);
}

$('statusFilter').onchange = draw;
const scheduledOnly = () => $('scheduledOnly').getAttribute('aria-pressed') === 'true';
$('scheduledOnly').onclick = () => {
  $('scheduledOnly').setAttribute('aria-pressed', String(!scheduledOnly()));
  $('ruleTypeFilter').onchange();
};
$('ruleTypeFilter').onchange = () => {
  if (!$('ruleTypeFilter').hidden) {
    const type = $('ruleTypeFilter').value;
    const params = new URLSearchParams();
    if (type !== 'all') params.set('type', type);
    if (scheduledOnly()) params.set('scheduled', '1');
    history.replaceState(null, '', '#/firewall/rules' + (params.size ? '?' + params : ''));
    $('ruleScope').hidden = !scheduledOnly();
  }
  draw();
};
document.addEventListener('click', (event) => {
  if (!event.target.closest('#backups')) $('backups').open = false;
});
document.addEventListener('keydown', (event) => {
  if (event.key === 'Escape' && $('backups').open) {
    $('backups').open = false;
    $('backups').querySelector('summary').focus();
  }
});

// Editor dan preview memakai revisi yang sama sampai isian berubah.
let previewed = '',
  previewRevision;
function updateFields() {
  const f = ruleEditor.elements.family.value,
    t = ruleEditor.elements.type.value;
  const incoming = ['dnat', 'redirect'].includes(t);
  function field(k, visible, required = false) {
    const i = ruleEditor.elements[k];
    i.disabled = !visible;
    i.closest('label').hidden = !visible;
    i.required = visible && required;
  }
  const filter = t === 'filter',
    ports = ruleEditor.elements.proto.value !== 'all';
  const limits = filter && ports && ruleEditor.elements.action.value === 'accept';
  field('chain', filter, true);
  field('action', filter, true);
  field('rate', limits);
  field('connections', limits);
  field('in_if', incoming || filter);
  field('out_if', filter ? ruleEditor.elements.chain.value === 'forward' : !incoming, !filter);
  field('port_alias', incoming || (filter && ports));
  field('dport', (incoming || (filter && ports)) && !ruleEditor.elements.port_alias.value, incoming);
  field('dest_port', incoming, t === 'redirect');
  ruleEditor.elements.proto.querySelector('[value="all"]').disabled = incoming;
  for (const v of [4, 6]) {
    const use = f === 'both' || f === 'ipv' + v,
      s = v === 4 ? '' : '6';
    field('sources' + s, use && !ruleEditor.elements.source_alias.value);
    field('dest_ip' + s, use && t === 'dnat', true);
    field('to_source' + s, use && t === 'snat', true);
  }
  previewed = '';
  $('save').disabled = true;
  $('script').textContent = '';
}

function openRuleEditor(r) {
  $('editorTitle').textContent = r?.id ? tr('Edit rule', 'Edit rule') : tr('Tambah rule');
  ruleEditor.reset();
  ruleEditor.elements.id.value = '';
  ruleEditor.hidden = false;
  if (r)
    for (const [k, v] of Object.entries(r)) {
      const i = ruleEditor.elements[k];
      if (!i) continue;
      if (k === 'enabled') i.checked = !!v;
      else if (k === 'starts' || k === 'expires') i.value = localTime(v);
      else if (['chain', 'action'].includes(k) && !v) continue;
      else {
        if ((k === 'in_if' || k === 'out_if') && v && !state.interfaces.includes(v))
          i.add(new Option(v + tr(' (tidak tersedia)', ' (unavailable)'), v));
        i.value = v ?? '';
      }
    }
  updateFields();
  ruleEditor.scrollIntoView();
}
ruleEditor.oninput = updateFields;
for (const k of ['family', 'proto', 'action', 'chain', 'source_alias', 'port_alias'])
  ruleEditor.elements[k].onchange = updateFields;
ruleEditor.elements.type.onchange = () => {
  ruleEditor.elements.proto.value = ['dnat', 'redirect', 'filter'].includes(ruleEditor.elements.type.value)
    ? 'tcp'
    : 'all';
  updateFields();
};
$('preview').onclick = run(async () => {
  if (!ruleEditor.reportValidity()) return;
  const data = readRuleForm(),
    key = JSON.stringify(data);
  const p = await api('preview', { ...data, revision: state.revision });
  if (key !== JSON.stringify(readRuleForm()) || ruleEditor.hidden) return;
  $('script').textContent =
    (p.warnings?.length
      ? tr('Potensi konflik', 'Potential conflicts') + '\n' + describe(p.warnings) + '\n\n'
      : '') + (p.script || tr('Tidak ada rule aktif'));
  previewRevision = p.revision;
  previewed = key;
  $('save').disabled = false;
});
ruleEditor.onsubmit = run(async () => {
  const data = readRuleForm();
  if (previewed !== JSON.stringify(data))
    throw new Error(tr('Lihat preview terbaru terlebih dahulu', 'Preview the latest changes first'));
  await secure('rules', { ...data, previewRevision }, tr('Terapkan rule', 'Apply rule') + ' · ' + data.name);
  ruleEditor.hidden = true;
  await load();
});
$('add').onclick = () => openRuleEditor($('ruleTypeFilter').value === 'filter' ? { type: 'filter' } : undefined);
$('cancel').onclick = () => (ruleEditor.hidden = true);
$('find').oninput = draw;
function revealPassword(visible) {
  $('loginPassword').type = visible ? 'text' : 'password';
  $('reveal').setAttribute('aria-pressed', String(visible));
}
$('reveal').onclick = () => revealPassword($('loginPassword').type === 'password');
$('login').onsubmit = run(async (e) => {
  if ($('signIn').disabled) return;
  $('signIn').disabled = true;
  revealPassword(false);
  try {
    await api('login', fields(e.target));
    e.target.reset();
    await load();
  } catch (error) {
    if (error.status === 401 && error.endpoint === 'login') {
      $('loginCode').value = '';
      if (error.message === tr('Masukkan kode 2FA')) $('loginCode').focus();
    }
    if (error.status === 401 && error.endpoint === 'me') {
      throw new Error(
        tr(
          'Sesi tidak terbaca. Periksa cookie browser dan gunakan HTTPS atau tunnel SSH.',
          'Session unavailable. Check browser cookies and use HTTPS or an SSH tunnel.',
        ),
      );
    }
    throw error;
  } finally {
    $('signIn').disabled = false;
  }
});
$('logout').onclick = run(async () => {
  await api('logout', {});
  location.reload();
});
$('loginLang').onchange = (e) => appearance(e.target.value);
for (const input of document.querySelectorAll('input[type=password]')) {
  input.minLength = 8;
  input.maxLength = 72;
  input.oninput = () => {
    const invalid = Array.from(input.value).length < 8 || new TextEncoder().encode(input.value).length > 72;
    input.setCustomValidity(invalid ? tr('Password minimal 8 karakter dan maksimal 72 byte') : '');
  };
  input.form.addEventListener('reset', () => input.setCustomValidity(''));
}
const fields = (form) => Object.fromEntries(new FormData(form));
async function secure(url, data, title, reset = false, retry = false) {
  if (
    state.deadline &&
    ['ha/sync', 'zones/apply', 'network/apply', 'live', 'rules', 'delete', 'aliases', 'backend', 'ipforward', 'restore', 'rollback', 'move'].includes(url)
  )
    throw Error(tr('Konfirmasi atau batalkan perubahan sebelumnya'));
  const verified = !retry && (await api('me')).verified;
  return new Promise((resolve, reject) => {
    const auth = $('auth'),
      form = $('authForm');
    form.reset();
    form.elements.password.disabled = verified;
    form.elements.password.closest('label').hidden = verified;
    $('actionTitle').textContent = title;
    $('resetLabel').hidden = !reset;
    form.elements.newPassword.disabled = !reset;
    form.elements.newPassword.required = reset;
    let sent = false;
    auth.onclose = () => {
      if (!auth.open) form.onsubmit = auth.onclose = null;
      form.reset();
      if (!sent) reject(new Error(''));
    };
    $('abort').onclick = () => auth.close();
    form.onsubmit = (e) => {
      e.preventDefault();
      sent = true;
      const body = { ...data, ...fields(form) };
      if (['rules', 'aliases', 'delete', 'move', 'backend', 'restore', 'rollback'].includes(url))
        body.revision ??= state.revision;
      form.reset();
      auth.close();
      resolve(api(url, body).catch((err) => {
        if (verified && err.status === 403 && err.message === 'Password required')
          return secure(url, data, title, reset, true);
        throw err;
      }));
    };
    auth.showModal();
    if (reset || !verified) form.elements[reset ? 'newPassword' : 'password'].focus();
  });
}
$('undo').onclick = run(async () => {
  await reviewChange('rollback/preview', 'rollback', {}, tr('Batalkan perubahan terakhir'));
});
$('backup').onclick = run(async () => {
  $('backups').open = false;
  const a = el('a', '');
  a.href = URL.createObjectURL(new Blob([JSON.stringify(await api('backup'), null, 2)]));
  a.download = 'firewall404-backup.json';
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
});
$('restore').onchange = run(async (e) => {
  $('backups').open = false;
  const file = e.target.files[0];
  e.target.value = '';
  if (!file) return;
  if (file.size > 8 * 1024 * 1024 || file.name.endsWith('.age'))
    throw Error(tr('Gunakan JSON terdekripsi hingga 8 MiB', 'Use decrypted JSON up to 8 MiB'));
  await reviewArchive(JSON.parse(await file.text()));
});
// Keep audit values as text, including user-supplied rule descriptions.
(() => {
  const panel = $('logs'), rows = $('audit'), filter = $('auditFilter');
  let request = 0;
  function search() {
    const query = filter.value.toLowerCase().trim();
    let count = 0;
    for (const row of rows.children) {
      row.hidden = !Array.from(row.cells).some(cell => cell.textContent.toLowerCase().includes(query));
      if (!row.hidden) count++;
    }
    $('auditStatus').textContent = count + ' / ' + rows.childElementCount + tr(' entri', ' entries');
  }
  const refresh = run(async () => {
    const ticket = ++request;
    rows.replaceChildren();
    $('auditStatus').textContent = '';
    if (!admin() || panel.hidden) return;
    const hint = tr('Cari pengguna, IP, aksi, detail', 'Search user, IP, action, details');
    filter.placeholder = hint;
    filter.setAttribute('aria-label', hint);
    $('auditUser').textContent = tr('Nama pengguna', 'Username');
    const data = await api('audit');
    if (ticket !== request || panel.hidden || !admin()) return;
    const labels = [...panel.querySelectorAll('th')].map(th => th.textContent);
    const fragment = document.createDocumentFragment();
    for (const entry of data) {
      const row = el('tr', '');
      const values = [entry.at + ' UTC', entry.username, entry.ip, entry.action, entry.detail];
      values.forEach((value, i) => {
        const cell = el('td', value);
        cell.dataset.label = labels[i];
        row.append(cell);
      });
      fragment.append(row);
    }
    rows.append(fragment);
    search();
  });
  filter.oninput = search;
  $('auditRefresh').onclick = refresh;
  panel.addEventListener('viewchange', refresh);
})();

function clearISPPassword() {
  $('uplinkPanel').querySelectorAll('input[type=password]').forEach(field => { field.value = ''; });
}

function clearSecrets() {
  clearISPPassword();
  $('notifications').querySelectorAll('input').forEach((input) => { input.value = ''; });
  $('qr').removeAttribute('src');
  $('manual').textContent = '';
  $('codes').hidden = true;
  $('codes').textContent = '';
  $('enroll').hidden = true;
  $('tfa').reset();
  $('passwordChange').reset();
  $('newUser').reset();
  $('enable').hidden = true;
  $('codeLabel').hidden = !me.totp;
}

function showPane(key) {
  if (['users', 'policy', 'notifications', 'software'].includes(key) && !admin()) key = 'account';
  if (pane !== key) clearSecrets();
  pane = key;
  if (key === 'software' && $('software').dataset.lang !== language) drawSoftware();
  if (key !== 'software') {
    $('software').replaceChildren();
    delete $('software').dataset.lang;
  }
  for (const item of $('panes').children) item.hidden = item.id !== pane;
}

function drawSoftware() {
  const box = $('software'), result = el('div', ''), status = el('p', '');
  box.dataset.lang = language;
  status.setAttribute('role', 'status');
  const check = action(tr('Periksa versi', 'Check versions'), async () => {
    check.disabled = true;
    result.replaceChildren();
    status.textContent = tr('Memeriksa GitHub Releases…', 'Checking GitHub Releases…');
    let data;
    try {
      data = await api('software/check', {});
    } finally {
      status.textContent = '';
      check.disabled = false;
    }
    if (!data.versions.length) {
      status.textContent = tr('Tidak ada versi lain yang kompatibel.', 'No other compatible versions found.');
      return;
    }
    const label = el('label', tr('Versi tujuan', 'Target version')), select = el('select', '');
    const notes = el('a', tr('Catatan rilis', 'Release notes')), warning = el('p', '');
    notes.target = '_blank';
    notes.rel = 'noopener noreferrer';
    select.id = 'softwareTarget';
    const down = v => v.localeCompare(me.appVersion, 'en', { numeric: true }) < 0;
    for (const v of data.versions)
      select.add(new Option('v' + v + ' · ' + (down(v) ? 'Downgrade' : 'Upgrade'), v));
    label.append(select);
    const apply = action('', async () => {
      if (state.pending || state.deadline || state.paused) throw Error(tr('Selesaikan perubahan dan aktifkan firewall terlebih dahulu'));
      const version = select.value;
      await secure('software/install', { version }, apply.textContent + ' · ' + me.appVersion + ' → ' + version, false, true);
      select.disabled = apply.disabled = true;
      status.textContent = tr('Permintaan diterima. Pantau konsol, lalu masuk kembali dan periksa versi.', 'Request accepted. Monitor the console, then sign in again and verify the version.');
    });
    apply.id = 'softwareInstall';
    select.onchange = () => {
      const older = down(select.value);
      notes.href = 'https://github.com/nz404/firewall404/releases/tag/v' + encodeURIComponent(select.value);
      warning.textContent = older
        ? tr('Downgrade dapat menghapus perbaikan keamanan dan fitur pembaruan. Siapkan snapshot VPS.', 'Downgrading may remove security fixes and the updater. Keep a VPS snapshot.')
        : tr('Pastikan konsol pemulihan tersedia.', 'Keep a recovery console available.');
      apply.className = older ? 'danger' : 'primary';
      apply.textContent = older ? 'Downgrade' : 'Upgrade';
      apply.disabled = !data.armed || !!(state.pending || state.deadline || state.paused);
    };
    select.onchange();
    if (!data.armed) status.textContent = tr('Buka izin dari konsol lalu periksa lagi.', 'Authorize from the console, then check again.');
    result.append(label, notes, warning, apply);
  });
  box.replaceChildren(el('h3', 'Firewall 404 · v' + me.appVersion),
    el('p', tr('Pilih rilis stabil dari GitHub. Tanda tangan diverifikasi sebelum instalasi. Kedua layanan berhenti sementara untuk backup terenkripsi dan instalasi.',
      'Choose a stable GitHub release. The signature is verified before installation. Both services stop briefly for an encrypted backup and installation.')),
    el('p', tr('Untuk mengizinkan satu instalasi selama 5 menit, jalankan di konsol server dan biarkan tetap terbuka.',
      'To authorize one installation for 5 minutes, run this on the server and keep the console open.')),
    el('code', 'sudo firewall404-update --panel'), el('p', ''), check, status, result);
}

function sessionItem(row) {
  const item = el('li', ''),
    desc = el('div', '');
  const date = (ms) => new Date(ms).toLocaleString(language === 'id' ? 'id-ID' : 'en-GB');
  desc.append(
    el(
      'strong',
      row.username + ' · ' + row.ip + (row.current ? tr(' · perangkat ini', ' · this device') : ''),
    ),
    el('small', row.agent),
    el('small', date(row.created) + ' → ' + date(row.expires)),
  );
  item.append(
    desc,
    action(
      tr('Cabut', 'Revoke'),
      async () => {
        const result = await secure(
          'sessions/revoke',
          { id: row.id },
          tr('Cabut sesi', 'Revoke session') + ' · ' + row.username + ' · ' + row.ip,
        );
        if (!result.signedOut) await settings();
      },
      true,
    ),
  );
  return item;
}

function userItem(u) {
  const li = el('li', ''),
    desc = el('div', '');
  desc.append(
    el('strong', u.username),
    el('small', u.role),
  );
  const factor = el('span', u.totp_enabled ? tr('2FA aktif', '2FA on') : tr('2FA mati', '2FA off'));
  factor.className = 'badge ' + (u.totp_enabled ? 'active' : 'off');
  desc.append(factor);
  li.append(desc);
  if (me.user !== u.username) {
    const update =
      (action, label, extra = {}) =>
      async () => {
        await secure(
          'users/update',
          { id: u.id, action, ...extra },
          label + ' · ' + u.username,
          action === 'reset',
        );
        await settings();
      };
    const role = u.role === 'admin' ? 'viewer' : 'admin',
      label = tr('Jadikan ', 'Make ') + role;
    const reset = tr('Reset password', 'Reset password'),
      del = tr('Hapus akun', 'Delete user');
    li.append(
      action(label, update('role', label, { role })),
      action(reset, update('reset', reset)),
      action(del, update('delete', del), true),
    );
  }
  return li;
}

function drawNotifications(targets) {
  const panel = $('notifications');
  panel.replaceChildren(
    el('h3', tr('Tujuan notifikasi', 'Notification destinations')),
    el('p', tr(
      'WAN Multi-WAN mati, tiga login gagal, pembaruan daftar gagal, atau rollback. Satu pesan per kejadian per 5 menit. Tes sekali per menit.',
      'Alerts for a monitored WAN outage, three failed logins, a failed list update or rollback. One per event type every 5 minutes. One test per minute.'
    )),
    action(tr('Perbarui status', 'Refresh status'), settings)
  );
  for (const provider of ['telegram', 'discord']) {
    const target = targets.find((row) => row.provider === provider);
    const name = provider === 'telegram' ? 'Telegram' : 'Discord';
    const form = el('form', '');
    form.dataset.provider = provider;
    const labels = {
      ready: tr('Aktif', 'Enabled'), queued: tr('Tes dalam antrean', 'Test queued'),
      test: tr('Tes', 'Test'), login: 'Login', wan: 'WAN', feed: tr('Daftar', 'List'),
      rollback: 'Rollback', sent: tr('terkirim', 'sent'), failed: tr('gagal', 'failed'),
    };
    const status = target ? target.status.split(' ').map((key) => labels[key]).join(' ') : tr('Mati', 'Off');
    const when = target?.updated ? new Date(target.updated * 1000).toLocaleString(language === 'id' ? 'id-ID' : 'en-GB') : '';
    const heading = el('h4', name);
    const badge = el('span', status);
    badge.className = 'badge ' + (target && !target.status.includes('failed') ? 'active' : 'off');
    heading.append(badge);
    if (when) heading.append(el('small', when));
    form.append(heading);
    const field = (title) => {
      const label = el('label', title);
      const input = document.createElement('input');
      input.type = 'password';
      input.autocomplete = 'new-password';
      input.required = true;
      input.maxLength = 256;
      label.append(input);
      form.append(label);
      return input;
    };
    const secret = field(provider === 'telegram' ? tr('Token bot', 'Bot token') : 'Discord webhook URL');
    const chat = provider === 'telegram' ? field(tr('ID chat numerik', 'Numeric chat ID')) : null;
    const submit = el('button', target ? tr('Ganti tujuan', 'Replace destination') : tr('Aktifkan', 'Enable'));
    submit.type = 'submit';
    submit.className = 'primary';
    form.onsubmit = run(async () => {
      const data = { provider, enabled: true, secret: secret.value.trim(), chat: chat?.value.trim() || '' };
      form.reset();
      await secure('notifications/save', data, submit.textContent + ' · ' + name);
      await settings();
    });
    const test = action(tr('Kirim tes', 'Send test'), async () => {
      await secure('notifications/test', { provider }, test.textContent + ' · ' + name);
      await settings();
    });
    test.disabled = !target;
    form.append(submit, test);
    if (target) form.append(action(tr('Matikan dan hapus', 'Disable and remove'), async () => {
      await secure('notifications/save', { provider, enabled: false }, tr('Hapus tujuan', 'Remove destination') + ' · ' + name);
      await settings();
    }, true));
    panel.append(form);
  }
}

async function settings() {
  const data = await api('settings');
  $('appVersion').textContent = 'Firewall 404 v' + me.appVersion;
  $('preferences').elements.lang.value = me.lang;
  $('preferences').elements.theme.value = me.theme;
  $('sessions').querySelector('h3').textContent = tr('Sesi masuk', 'Signed-in sessions') + ' · ' + data.sessions.length;
  $('sessionScope').textContent = admin()
    ? tr('Semua akun', 'All accounts')
    : tr('Hanya akun saya', 'My account only');
  $('sessionList').replaceChildren(...data.sessions.map(sessionItem));
  $('factorState').className = 'badge ' + (me.totp ? 'active' : 'off');
  $('factorState').textContent = me.totp
    ? tr('2FA aktif', '2FA is enabled')
    : tr('2FA belum aktif', '2FA is off');
  $('setup').hidden = !!me.totp;
  $('enable').hidden = me.totp || $('enroll').hidden;
  $('codeLabel').hidden = !me.totp && $('enroll').hidden;
  $('disable').hidden = $('recoveryBlock').hidden = !me.totp;
  $('remaining').textContent = tr('Kode tersisa', 'Remaining codes') + ' · ' + data.remaining;
  if (admin()) {
    drawNotifications(data.notifications || []);
    $('users').querySelector('h3').textContent = tr('Akun', 'Accounts') + ' · ' + data.users.length;
    $('policy').querySelector('h3').textContent = tr('Batas login dan retensi', 'Login limits and retention');
    $('userList').replaceChildren(...data.users.map(userItem));
    for (const key of ['minutes', 'attempts', 'retention'])
      $('policyForm').elements[key].value = data.policy[key];
    $('allowForm').elements.allow.value = state.allowlist || '';
    $('clientIP').textContent = tr('Alamat Anda', 'Your address') + ' · ' + (state.clientIP || '—');
    $('backendForm').elements.backend.value = data.policy.backend;
  }
  showPane(pane);
}
$('refreshSessions').onclick = run(settings);
$('preferences').onsubmit = run(async (e) => {
  const chosen = fields(e.target);
  const saved = await api('preferences', chosen);
  appearance(saved.lang ?? chosen.lang, saved.theme ?? chosen.theme);
  await load();
  notify(tr('Tampilan disimpan', 'Appearance saved'), true);
});
$('passwordChange').onsubmit = run(async (e) => {
  const { newPassword, repeat } = fields(e.target);
  if (newPassword !== repeat) throw Error(tr('Password baru tidak sama', 'New passwords do not match'));
  await secure('password', { newPassword }, tr('Ganti password'));
});
$('newUser').onsubmit = run(async (e) => {
  const data = fields(e.target);
  await secure('users/create', data, tr('Tambah pengguna') + ' · ' + data.username + ' · ' + data.role);
  e.target.reset();
  await settings();
});
$('policyForm').onsubmit = run(async (e) => {
  const data = Object.fromEntries(Object.entries(fields(e.target)).map(([k, v]) => [k, Number(v)]));
  await secure(
    'policy',
    data,
    tr('Simpan kebijakan') + ' · ' + tr('Retensi audit (hari)') + ' ' + data.retention,
  );
  await load();
  notify(tr('Kebijakan disimpan', 'Policy saved'), true);
});
for (const [id, family] of [['ipf', 'ipv4'], ['ipf6', 'ipv6']]) {
  $(id).onclick = run(async () => {
    await secure('ipforward', { family, revision: state.revision },
      tr('Aktifkan forwarding permanen', 'Enable persistent forwarding') + ' · ' + family);
    await load();
    $('pending').scrollIntoView({ block: 'start' });
  });
}
$('backendForm').onsubmit = run(async (e) => {
  const data = fields(e.target);
  await secure('backend', data, tr('Terapkan backend') + ' · ' + data.backend);
  await load();
  $('pending').scrollIntoView({ block: 'start' });
});
$('tfa').onsubmit = (e) => e.preventDefault();
$('setup').onclick = run(async () => {
  const d = await secure('2fa/setup', {}, tr('Buat QR'));
  $('enroll').hidden = $('enable').hidden = $('codeLabel').hidden = false;
  $('qr').src = d.qr;
  $('manual').textContent = tr('Kunci manual', 'Manual key') + ' · ' + d.secret;
});
async function showCodes(data) {
  clearSecrets();
  $('codes').hidden = false;
  $('codes').textContent =
    tr('Simpan sekarang. Kode hanya muncul sekali.', 'Save these codes now. They appear only once.') +
    '\n' +
    data.codes.join('\n');
  await load();
}
$('enable').onclick = run(async () =>
  showCodes(await secure('2fa/enable', fields($('tfa')), tr('Aktifkan 2FA'))),
);
$('regenerate').onclick = run(async () => showCodes(await secure('2fa/recovery', {}, tr('Buat ulang kode'))));
$('disable').onclick = run(async () => {
  await secure('2fa/disable', fields($('tfa')), tr('Nonaktifkan 2FA'));
  clearSecrets();
  await load();
});
$('msg').onclick = () => notify('');

// Keep routes in fragments so reload and browser history need no server routes.
const panelNav = (() => {
  const nav = $('primaryNav'), toggle = $('menuToggle'), logo = $('dashBtn');
  const narrow = matchMedia('(max-width: 1120px)');
  const pages = new Map(), badges = new Map();
  let current, expanded, menuKey, focusNext = true;
  const groups = [
    ['system', 'System', 'Sistem', [
      ['general', 'General', 'Umum', 'settings', 'account'],
      ['users', 'Users', 'Pengguna', 'settings', 'users', true],
      ['security', 'Security & 2FA', 'Keamanan & 2FA', 'settings', 'security'],
      ['sessions', 'Active Sessions', 'Sesi Aktif', 'settings', 'sessions'],
      ['policy', 'Access Policy', 'Kebijakan Akses', 'settings', 'policy', true],
      ['notifications', 'Notifications', 'Notifikasi', 'settings', 'notifications', true],
      ['backup', 'Backup & History', 'Backup & Riwayat', 'history', 'historyPanel', true],
      ['update', 'Update', 'Pembaruan', 'settings', 'software', true],
      ['advanced', 'Advanced', 'Lanjutan', 'settings', 'network'],
    ]],
    ['interfaces', 'Interfaces', 'Interface', [
      ['overview', 'Overview', 'Ikhtisar', 'network', 'Links'],
      ['zones', 'Assignments & Zones', 'Penetapan & Zona', 'network', 'Zones'],
      ['ipv4', 'IPv4', 'IPv4', 'network', 'ipv4'],
      ['ipv6', 'IPv6', 'IPv6', 'network', 'ipv6'],
      ['multi-wan', 'Multi-WAN', 'Multi-WAN', 'network', 'MultiWAN', true],
    ]],
    ['firewall', 'Firewall', 'Firewall', [
      ['rules', 'Rules & NAT', 'Aturan & NAT', 'rules'],
      ['aliases', 'Aliases', 'Alias', 'aliases'],
      ['linux', 'Linux Rules', 'Aturan Linux', 'linux', null, true],
      ['protection', 'Blocklists & Protection', 'Daftar Blokir & Proteksi', 'network', 'Protection', true],
      ['geoip', 'GeoIP', 'GeoIP', 'network', 'GeoIP', true],
      ['shaping', 'Traffic Shaper', 'Pengaturan Bandwidth', 'network', 'Shaping', true],
    ]],
    ['services', 'Services', 'Layanan', [
      ['dhcp', 'DHCP', 'DHCP', 'network', 'Services', true],
      ['dns', 'DNS', 'DNS', 'network', 'Services', true],
      ['inspection', 'IDS / IPS', 'IDS / IPS', 'network', 'Inspection', true],
      ['routing', 'Dynamic Routing (FRR)', 'Routing Dinamis (FRR)', 'network', 'Routing', true],
      ['ha', 'High Availability', 'High Availability', 'network', 'HA', true],
    ]],
    ['vpn', 'VPN', 'VPN', [
      ['wireguard', 'WireGuard', 'WireGuard', 'network', 'WireGuard', true],
    ]],
    ['status', 'Status', 'Status', [
      ['ipv4', 'IPv4', 'IPv4', 'dashboard', 'ipv4', true],
      ['ipv6', 'IPv6', 'IPv6', 'dashboard', 'ipv6', true],
      ['live-log', 'Live Log', 'Log Langsung', 'log', 'packetPanel', true],
      ['connections', 'Connections', 'Koneksi', 'dashboard', 'connections', true],
      ['health', 'Service Health', 'Status Layanan', 'dashboard', 'health', false],
      ['audit', 'Audit Log', 'Log Audit', 'log', 'logs', true],
    ]],
    ['diagnostics', 'Diagnostics', 'Diagnostik', [
      ['health', 'Health Check', 'Pemeriksaan Sistem', 'diagnostic', 'health', true],
      ['probes', 'Network Tests', 'Uji Jaringan', 'diagnostic', 'probes', true],
      ['tables', 'Network Tables', 'Tabel Jaringan', 'diagnostic', 'tables', true],
      ['services', 'Service Control', 'Kontrol Layanan', 'diagnostic', 'services', true],
      ['logs', 'Service Logs', 'Log Layanan', 'diagnostic', 'log', true],
      ['rules', 'Active Ruleset', 'Ruleset Aktif', 'diagnostic', 'rules', true],
      ['why', 'Why is this blocked?', 'Mengapa diblokir?', 'diagnostic', 'why', true],
    ]],
    ['help', 'Help', 'Bantuan', [
      ['docs', 'Documentation', 'Dokumentasi', 'docs'],
      ['about', 'About Firewall 404', 'Tentang Firewall 404', 'about'],
    ]],
  ];

  function collapse() {
    if (!expanded) return;
    expanded.setAttribute('aria-expanded', 'false');
    expanded.nextElementSibling.hidden = true;
    expanded = null;
  }
  function close() {
    collapse();
    toggle.setAttribute('aria-expanded', 'false');
    nav.hidden = narrow.matches;
  }
  function expand(button) {
    collapse();
    expanded = button;
    button.setAttribute('aria-expanded', 'true');
    button.nextElementSibling.hidden = false;
  }
  function build() {
    close();
    nav.replaceChildren();
    pages.clear();
    const home = tr('Dasbor', 'Dashboard');
    pages.set('dashboard', { view: 'dashboard', title: 'Firewall 404', label: home, link: logo });
    logo.title = tr('Kembali ke dasbor', 'Back to dashboard');
    logo.setAttribute('aria-label', 'Firewall 404 · ' + logo.title);
    nav.setAttribute('aria-label', tr('Navigasi utama', 'Main navigation'));
    toggle.setAttribute('aria-label', tr('Menu navigasi', 'Navigation menu'));
    $('crumbs').setAttribute('aria-label', tr('Lokasi halaman', 'Breadcrumb'));
    const guides = [
      ['installation', 'Pemasangan dan aktivasi', 'Installation and activation'],
      ['deploy', 'Penerapan dan pemulihan', 'Deployment and recovery'],
      ['rules', 'Aturan firewall', 'Firewall rules'],
      ['wireguard', 'VPN WireGuard', 'WireGuard VPN'],
      ['vm', 'Pengujian di VM', 'VM testing'],
    ];
    $('guideList').replaceChildren(...guides.map(([file, id, en]) => {
      const item = el('li', ''), link = el('a', tr(id, en));
      link.href = 'https://github.com/nz404/firewall404/blob/beta/docs/' + file + '.md';
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      item.append(link);
      return item;
    }));
    $('systemTabs').replaceChildren();
    $('systemTabs').setAttribute('aria-label', tr('Sistem', 'System'));
    $('serviceTabs').replaceChildren();
    $('serviceTabs').setAttribute('aria-label', tr('Layanan', 'Services'));
    $('interfaceTabs').replaceChildren();
    $('interfaceTabs').setAttribute('aria-label', tr('Interface', 'Interfaces'));
    $('firewallTabs').replaceChildren();
    $('firewallTabs').setAttribute('aria-label', 'Firewall');
    $('statusTabs').replaceChildren();
    $('diagnosticTabs').replaceChildren();
    $('diagnosticTabs').setAttribute('aria-label', tr('Diagnostik', 'Diagnostics'));
    $('statusTabs').setAttribute('aria-label', 'Status');
    for (const [group, en, id, items] of groups) {
      const title = tr(id, en), wrap = el('div', ''), button = el('button', title), list = el('div', '');
      list.id = 'links-' + group;
      list.hidden = true;
      button.setAttribute('aria-expanded', 'false');
      button.setAttribute('aria-controls', list.id);
      button.onclick = () => expanded === button ? collapse() : expand(button);
      for (const [slug, eng, ind, view, key, restricted, target] of items) {
        if (restricted && !admin()) continue;
        const label = tr(ind, eng), link = el('a', label), path = group + '/' + slug;
        link.href = '#/' + path;
        if (group === 'system') {
          const tab = link.cloneNode(true);
          tab.dataset.pane = key;
          $('systemTabs').append(tab);
        }
        if (group === 'services') $('serviceTabs').append(link.cloneNode(true));
        if (group === 'interfaces') $('interfaceTabs').append(link.cloneNode(true));
        if (group === 'firewall') $('firewallTabs').append(link.cloneNode(true));
        if (group === 'status') $('statusTabs').append(link.cloneNode(true));
        if (group === 'diagnostics') $('diagnosticTabs').append(link.cloneNode(true));
        pages.set(path, { title, label, view, key, link, button, target });
        list.append(link);
      }
      if (list.childElementCount) {
        wrap.append(button, list);
        nav.append(wrap);
      }
    }
    for (const [path, ok] of badges) availability(path, ok);
  }

  // A stopped service alone does not prove its package is missing.
  function availability(path, ok) {
    badges.set(path, ok);
    const link = pages.get(path)?.link;
    if (!link) return;
    const tab = Array.from($('serviceTabs').children).find(a => a.hash === link.hash);
    for (const item of [link, tab]) {
      if (!item) continue;
      item.querySelector('small')?.remove();
      if (!ok) item.append(el('small', tr('Tidak tersedia', 'Unavailable')));
    }
  }

  function sync() {
    const key = language + ':' + me.role;
    if (menuKey !== key) {
      menuKey = key;
      build();
    }
    let path = location.hash.slice(2);
    if (path !== 'interfaces/ipv4' && path !== 'interfaces/overview') clearISPPassword();
    if (/^interfaces\/(addresses|routes|wan)$/.test(path)) {
      path = 'interfaces/ipv4';
      history.replaceState(null, '', '#/' + path);
    }
    const legacy = new Map([
      ['interfaces/vlan-bridge', 'interfaces/overview'],
      ['firewall/nat', 'firewall/rules?type=nat'],
      ['firewall/schedules', 'firewall/rules?scheduled=1'],
    ]);
    if (legacy.has(path)) {
      path = legacy.get(path);
      history.replaceState(null, '', '#/' + path);
    }
    const params = new URLSearchParams(path.startsWith('firewall/rules?') ? path.split('?')[1] : '');
    if (params.size) path = 'firewall/rules';
    $('scheduledOnly').setAttribute('aria-pressed', String(params.get('scheduled') === '1'));
    $('ruleTypeFilter').value = ['filter','nat'].includes(params.get('type')) ? params.get('type') : 'all';
    $('ruleTypeFilter').hidden = path !== 'firewall/rules';
    if (!location.hash.startsWith('#/') || !pages.has(path)) {
      path = 'dashboard';
      history.replaceState(null, '', '#/dashboard');
    }
    const page = pages.get(path);
    const changed = current !== page;
    if (changed) {
      clearSecrets();
      close();
      focusNext = true;
      $('historyPanel').open = false;
    }
    current = page;
    settingsOpen = page.view === 'settings';
    linuxOpen = page.view === 'linux';
    netOpen = page.view === 'network';
    if (netOpen) category = page.key;
    if (settingsOpen) showPane(page.key);
    const isStatus = path.startsWith('status/');
    $('statusTabs').hidden = !isStatus;
    $('diagnosticView').hidden = $('diagnosticTabs').hidden = page.view !== 'diagnostic';
    if (page.view === 'diagnostic') {
      $('diagnosticView').querySelector('h2').textContent = page.label;
      drawDiagnostics(page.key);
    } else $('diagnosticPanel').replaceChildren();
    $('systemTabs').hidden = !path.startsWith('system/');
    $('serviceTabs').hidden = !path.startsWith('services/');
    $('servicePanel').dataset.page = path === 'services/dns' ? 'dns' : 'dhcp';
    $('interfaceTabs').hidden = !path.startsWith('interfaces/');
    $('firewallTabs').hidden = !path.startsWith('firewall/');
    for (const tab of document.querySelectorAll('.pageTabs a')) {
      if (tab.hash === '#/' + path) tab.setAttribute('aria-current', 'page');
      else tab.removeAttribute('aria-current');
    }
    $('statusLogs').hidden = page.view !== 'log';
    $('statusLogs').querySelector('h2').textContent = page.label;
    $('packetPanel').hidden = page.key !== 'packetPanel' || !admin();
    $('logs').hidden = page.key !== 'logs' || !admin();
    $('packetDraft').textContent = tr('Draf', 'Draft');
    const ipPage = isStatus && ['ipv4','ipv6'].includes(page.key);
    $('dashboard').dataset.family = ipPage ? page.key : '';
    $('ipSummary').hidden = isStatus && !ipPage;
    $('ipDetails').hidden = !ipPage;
    $('dashboard').hidden = page.view !== 'dashboard';
    $('dashboard').classList.toggle('focused', isStatus);
    $('dashboard').querySelector('h2').textContent = isStatus ? page.label : tr('Dasbor', 'Dashboard');
    $('dashMetrics').hidden = $('trafficPanel').hidden = isStatus;
    $('healthPanel').hidden = ipPage;
    $('dashMiddle').hidden = $('dashTime').hidden = page.key === 'connections';
    $('dashConnections').hidden = !admin() || page.key === 'health';
    $('cpuCaption').textContent = tr('Penggunaan prosesor', 'Processor usage');
    for (const link of document.querySelectorAll('.dashMore')) {
      link.textContent = tr('Lihat semua', 'View all') + ' →';
      const target = pages.get(link.hash.slice(2));
      if (target) link.setAttribute('aria-label', link.textContent + ' ' + target.label);
    }
    $('aliases').hidden = page.view !== 'aliases';
    if (page.view === 'aliases') $('aliases').querySelector('h2').textContent = page.label;
    $('rulesView').hidden = page.view !== 'rules';
    $('ruleScope').hidden = !scheduledOnly();
    $('ruleScope').textContent = tr('Rule dengan waktu mulai atau berakhir. Atur jadwal di editor rule.',
           'Rules with a start or end time. Set the schedule in the rule editor.');
    $('settingsView').hidden = !settingsOpen;
    if (settingsOpen) $('settingsView').querySelector('h2').textContent = page.label;
    const historyOpen = page.view === 'history' && admin();
    $('historyView').hidden = !historyOpen;
    // Reuse the exact same controls and handlers in Rules and Backup & History.
    if (historyOpen) {
      $('historyView').querySelector('h2').textContent = page.label;
      if ($('historyPanel').parentElement !== $('historyView')) {
        $('historyView').append($('historyPanel'));
        $('historyActions').append($('backups'));
      }
    } else if ($('historyPanel').parentElement === $('historyView')) {
      $('conflict').before($('historyPanel'));
      $('add').before($('backups'));
    }
    $('linuxView').hidden = !linuxOpen;
    $('netView').hidden = !netOpen;
    $('docsView').hidden = page.view !== 'docs';
    $('aboutView').hidden = page.view !== 'about';
    $('aboutVersion').textContent = 'v' + me.appVersion;
    if (netOpen) $('netView').querySelector('h2').textContent = page.label;
    if (page.view === 'rules') $('rulesView').querySelector('h2').textContent = page.label;
    for (const item of pages.values()) item.link.removeAttribute('aria-current');
    page.link.setAttribute('aria-current', 'page');
    for (const b of nav.querySelectorAll('button')) b.classList.toggle('selected', b === page.button);
    const crumbs = $('crumbs');
    crumbs.replaceChildren();
    if (page.title) crumbs.append(el('span', page.title), el('span', '/'));
    const here = el('strong', page.label);
    here.setAttribute('aria-current', 'page');
    crumbs.append(here);
    document.title = page.label + ' · Firewall 404';
    if (changed) {
      for (const id of ['dashboard', 'packetPanel', 'logs']) $(id).dispatchEvent(new Event('viewchange'));
    }
  }

  function focusTarget() {
    if (!focusNext) return;
    focusNext = false;
    if (current.view === 'history' && admin()) $('historyPanel').open = true;
    const target = current.target && $(current.target);
    window.scrollTo(0, 0);
    if (target) {
      target.tabIndex = -1;
      target.focus({ preventScroll: true });
      target.scrollIntoView({ block: 'start' });
    } else $('crumbs').focus({ preventScroll: true });
  }
  const filtered = () => scheduledOnly() || $('ruleTypeFilter').value !== 'all';
  function includesRule(rule) {
    if (scheduledOnly() && !(rule.starts || rule.expires)) return false;
    const type = $('ruleTypeFilter').value;
    return type === 'all' || (type === 'filter' ? rule.type === 'filter' : rule.type !== 'filter');
  }
  // The two dnsmasq views share one editor and one review transaction.
  function switchServicePage(path) {
    if (current?.key !== 'Services' || pages.get(path)?.key !== 'Services' ||
        !admin() || $('servicePanel').hidden || !$('serviceReview')) return false;
    sync();
    focusTarget();
    return true;
  }
  async function go(path, local = false) {
    close();
    if (location.hash !== '#/' + path) history.pushState(null, '', '#/' + path);
    focusNext = true;
    if (switchServicePage(path)) return;
    // Switching account tabs must not replace a form while the user is typing.
    const next = pages.get(path);
    if (settingsOpen && next?.view === 'settings') {
      sync();
      if (['sessions', 'users'].includes(next.key)) await settings();
      focusTarget();
      return;
    }
    if (!local) return load();
    sync();
    draw();
    focusTarget();
  }
  function followPage(event) {
    const link = event.target.closest('a');
    if (!link || event.button || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    if (link.target) return close();
    run(() => go(link.hash.slice(2)))(event);
  }
  $('mast').addEventListener('click', followPage);
  $('systemTabs').addEventListener('click', followPage);
  toggle.onclick = () => {
    if (!nav.hidden) return close();
    nav.hidden = false;
    toggle.setAttribute('aria-expanded', 'true');
    nav.querySelector('button').focus();
  };
  narrow.addEventListener('change', close);
  for (const type of ['click', 'focusin']) document.addEventListener(type, e => {
    if (!nav.contains(e.target) && !toggle.contains(e.target)) close();
  });
  $('mast').addEventListener('keydown', e => {
    if (e.key === 'Escape') {
      if (expanded) { expanded.focus(); collapse(); }
      else if (narrow.matches && !nav.hidden) { close(); toggle.focus(); }
      return;
    }
    if (!nav.contains(e.target)) return;
    const heads = [...nav.querySelectorAll('button')];
    const head = e.target.closest('button') || expanded;
    if (!head) return;
    const move = (items, from, delta) => items[(items.indexOf(from) + delta + items.length) % items.length].focus();
    if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
      collapse();
      move(heads, head, e.key === 'ArrowLeft' ? -1 : 1);
    } else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      if (expanded !== head) expand(head);
      const links = [...head.nextElementSibling.children];
      if (e.target === head) links[e.key === 'ArrowDown' ? 0 : links.length - 1].focus();
      else move(links, e.target, e.key === 'ArrowDown' ? 1 : -1);
    } else if (e.key === ' ' && e.target.matches('a')) e.target.click();
    else return;
    e.preventDefault();
  });
  window.addEventListener('hashchange', run(async () => {
    if (!$('app').hidden && !switchServicePage(location.hash.slice(2))) await load();
  }));
  return { sync, focusTarget, go, filtered, includesRule, availability };
})();

document.addEventListener('DOMContentLoaded', run(async () => {
  try {
    await load();
  } catch (error) {
    if (error.status !== 401 || csrf) throw error;
  }
}));
