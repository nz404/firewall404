'use strict';

let inventory, category = 'Links';
const netForm = $('netForm');
const editable = (link) => admin() && !state.pending && link && link.Name !== 'lo' &&
  (link.Owner === 'Firewall 404' || $('override').checked);

async function reviewNetwork(change) {
  return reviewChange('network/preview', 'network/apply', {network: change},
    tr('Terapkan perubahan jaringan', 'Apply network changes'));
}

async function reviewChange(previewPath, applyPath, body, title) {
  const revision = state.revision;
  body.revision = revision;
  const preview = await api(previewPath, body);
  const dialog = $('netReview');
  $('geoReviewCredit').hidden = !preview.script?.includes('DB-IP Lite');
  $('netPreview').textContent = (preview.comparison ?
    archiveDiff(preview.comparison.before, preview.comparison.after) + '\n\n' : '') + preview.script;
  dialog.returnValue = '';
  const decision = new Promise(resolve => {
    dialog.onclose = () => resolve(dialog.returnValue === 'apply');
  });
  dialog.showModal();
  if (!await decision) return;
  if (revision !== state.revision) throw Error(tr('Revisi berubah atau menunggu konfirmasi. Muat ulang.'));
  if (body.network) body.network.proof = preview.proof;
  if (preview.zoneProof) body.zoneProof = preview.zoneProof;
  await secure(applyPath, body, title);
  await load();
  $('pending').scrollIntoView({ block: 'start' });
}

$('allowForm').onsubmit = run(async e => {
  const allow = fields(e.target).allow.trim();
  if (!allow) throw Error(tr('Masukkan IP atau CIDR', 'Enter an IP or CIDR'));
  await reviewNetwork({ allow });
});

function networkSteps(...steps) {
  return reviewNetwork({ steps, override: $('override').checked });
}

function editNetwork(kind, old = {}) {
  const box = $('netFields');
  box.replaceChildren();
  $('netTitle').textContent = (old.name ? 'Edit' : tr('Tambah', 'Add')) + ' · ' + kind.toUpperCase();
  function field(key, title, placeholder, min, max) {
    const label = el('label', title);
    const input = document.createElement('input');
    input.name = key;
    input.required = key !== 'gateway';
    input.placeholder = placeholder || '';
    input.value = old[key] ?? (key === 'metric' ? 100 : '');
    if (min !== undefined) Object.assign(input, { type: 'number', min, max });
    else input.maxLength = key === 'name' ? 15 : 50;
    label.append(input);
    box.append(label);
  }
  function device(key, title) {
    const label = el('label', title);
    const menu = document.createElement('select');
    menu.name = key;
    menu.required = true;
    for (const l of inventory.Links.filter(editable)) menu.add(new Option(l.Name, l.Name));
    if (old.name) menu.value = old.name;
    label.append(menu);
    box.append(label);
  }
  if (kind === 'bridge' || kind === 'vlan') {
    field('name', tr('Nama'), kind === 'bridge' ? 'br-lab' : 'vlan20');
    if (kind === 'vlan') {
      device('parent', tr('Induk', 'Parent'));
      field('vlan', 'VLAN ID', '20', 1, 4094);
    }
  } else if (kind === 'mtu') {
    field('mtu', old.name + ' · MTU', '1500', 1280, 65535);
  } else {
    device('name', 'Interface');
    field('cidr', kind === 'route' ? tr('Tujuan', 'Destination') + ' CIDR' : 'IP / CIDR',
      kind === 'route' ? '0.0.0.0/0 · ::/0' : '192.0.2.1/24');
    if (kind === 'route') {
      field('gateway', 'Gateway', '192.0.2.254');
      field('metric', 'Metric', '100', 0, 2147483647);
    }
  }
  netForm.hidden = false;
  box.querySelector('input,select').focus();
  netForm.onsubmit = run(async () => {
    const next = { kind, ...fields(netForm) };
    if (kind === 'mtu') next.name = old.name;
    for (const k of ['metric', 'mtu', 'vlan']) if (k in next) next[k] = Number(next[k]);
    if (kind === 'route' && next.cidr.includes(':') && !next.metric) throw Error(tr('Metric IPv6 minimal 1', 'IPv6 metric must be at least 1'));
    if (old.boot) next.boot = true;
    if (kind === 'route' && old.name) return networkSteps({ ...old, remove: true }, next);
    await networkSteps(next);
  });
}

function drawNetwork() {
  netForm.hidden = true;
  $('overrideWarning').hidden = !$('override').checked;
  $('inventoryPanel').hidden = ['Zones', 'Services', 'Protection', 'WireGuard', 'GeoIP', 'MultiWAN', 'HA', 'Routing', 'Inspection', 'Shaping'].includes(category);
  $('servicePanel').hidden = category !== 'Services' || !admin();
  $('protectionPanel').hidden = category !== 'Protection' || !admin();
  $('zonePanel').hidden = category !== 'Zones';
  $('wgPanel').hidden = category !== 'WireGuard' || !admin();
  $('geoPanel').hidden = category !== 'GeoIP' || !admin();
  $('wanPanel').hidden = category !== 'MultiWAN' || !admin();
  $('shapePanel').hidden = category !== 'Shaping' || !admin();
  $('inspectionPanel').hidden = category !== 'Inspection' || !admin();
  $('haPanel').hidden = category !== 'HA' || !admin();
  $('routingPanel').hidden = category !== 'Routing' || !admin();
  if (category === 'HA') return admin() && run(drawHA)();
  if (category === 'Routing') return admin() && run(drawRouting)();
  if (category === 'Inspection') return admin() && run(drawInspection)();
  if (category === 'Shaping') return admin() && run(drawShaping)();
  if (category === 'MultiWAN') return admin() && run(drawMultiWAN)();
  if (category === 'GeoIP') return admin() && drawGeo();
  if (category === 'WireGuard') return admin() && run(drawWireGuard)();
  if (category === 'Protection') return admin() && run(drawProtection)();
  if (category === 'Services') return admin() && drawServices();
  if (category === 'Zones') return drawZones();
  const add = $('netAdd');
  add.replaceChildren();
  const canSelect = inventory.Links.some(editable);
  if (admin() && !state.pending) {
    const kinds = category === 'Links' ? ['bridge', 'vlan'] : [category === 'Routes' ? 'route' : 'address'];
    const labels = { bridge: 'Bridge', vlan: 'VLAN', address: tr('Alamat IP', 'IP address'), route: tr('Rute', 'Route') };
    for (const kind of kinds) {
      const b = action('+ ' + labels[kind], () => editNetwork(kind));
      b.disabled = kind !== 'bridge' && !canSelect;
      add.append(b);
    }
  }
  const list = $('netList');
  list.replaceChildren();
  const virtualFirst = location.hash === '#/interfaces/vlan-bridge';
  const virtual = link => link.Type === 'bridge' || link.Type === 'vlan';
  const rows = inventory[category] || [];
  const titles = {
    Links: tr('Interface jaringan', 'Network interfaces'),
    Addresses: tr('Alamat terpasang', 'Assigned addresses'),
    Routes: tr('Tabel rute', 'Routing table'),
  };
  $('inventoryTitle').textContent = virtualFirst
    ? 'VLAN & Bridge · ' + rows.filter(virtual).length + ' / ' + rows.length
    : titles[category] + ' · ' + rows.length;
  // Keep the original inventory order for device selectors and other views.
  const visible = virtualFirst ? [...rows].sort((a, b) => Number(virtual(b)) - Number(virtual(a))) : rows;
  const locale = language === 'id' ? 'id-ID' : 'en-GB';
  for (const row of visible) {
    const li = el('li', ''), info = el('div', ''), buttons = el('div', '');
    buttons.className = 'actions';
    const detail = el('div', ''), owner = el('div', '');
    detail.className = 'inventoryDetail';
    owner.className = 'inventoryOwner';
    const s = row.Step;
    const link = s ? inventory.Links.find(l => l.Name === s.name) : row;
    if (!s) {
      const label = el('strong', link.Name + ' · ' + link.Type + (link.VLAN ? ' ' + link.VLAN + ' / ' + link.Parent : ''));
      const adminState = link.Up ? 'UP' : 'DOWN';
      const operational = link.Status?.toUpperCase();
      const differs = operational && operational !== adminState;
      const badge = el('span', differs ? adminState + ' · ' + link.Status : adminState);
      badge.title = tr('Administratif', 'Administrative') + ' · ' + adminState +
        ' / ' + tr('Operasional', 'Operational') + ' · ' + (link.Status || '—');
      badge.className = 'badge ' + (link.Up && operational !== 'DOWN' ? 'active' : 'off');
      const head = el('div', '');
      head.className = 'ruleTitle';
      head.append(label, badge);
      info.append(head, el('code', (link.MAC || '—') + ' · MTU ' + link.MTU));
      for (const direction of ['RX', 'TX']) {
        const line = el('div', '');
        line.append(el('strong', direction), el('span', link[direction].toLocaleString(locale) + ' B'),
          el('small', link[direction + 'Packets'].toLocaleString(locale) + ' pkt'));
        detail.append(line);
      }
      if (editable(link)) {
        const name = link.Name;
        buttons.append(action(link.Up ? 'Down' : 'Up', () => networkSteps({ kind: 'link', name, up: !link.Up })),
          action('MTU', () => editNetwork('mtu', { name, mtu: link.MTU })));
        if (link.Owner === 'Firewall 404') buttons.append(action(tr('Hapus', 'Delete'), () =>
          networkSteps({ kind: link.Type, name, parent: link.Parent, vlan: link.VLAN, remove: true }), true));
      }
    } else {
      const route = s.kind === 'route';
      info.append(el('strong', s.cidr + (s.cidr.endsWith('/0') ? ' · default' : '')),
        el('code', (s.name || '—') + ' · ' + (s.cidr.includes(':') ? 'IPv6' : 'IPv4')));
      detail.append(el('span', row.Origin || '—'));
      if (route) detail.append(el('code', 'Gateway ' + (s.gateway || '—')),
        el('small', 'Metric ' + (s.metric || 0) + ' · ' + tr('Tabel', 'Table') + ' ' + row.Table));
      if (editable(link) && !row.Locked) {
        if (route) buttons.append(action('Edit', () => editNetwork('route', s)));
        buttons.append(action(tr('Hapus', 'Delete'), () => networkSteps({ ...s, remove: true }), true));
      }
    }
    owner.append(el('small', tr('Pengelola', 'Managed by')), el('span', link?.Owner || 'kernel'));
    const zone = state.zones?.groups?.find(group => group.interfaces?.includes(link?.Name));
    if (zone) owner.append(el('small', tr('Zona', 'Zone') + ' · ' + zone.name +
      (state.zones.enabled ? '' : tr(' (filter mati)', ' (filter off)'))));
    if (!buttons.children.length) buttons.append(el('small', tr('Hanya baca', 'Read only')));
    li.append(info, detail, owner, buttons);
    list.append(li);
  }
  if (!list.children.length) list.append(el('li', tr('Tidak ada data', 'No entries')));
}

async function refreshNetwork() {
  $('override').checked = false;
  $('netList').replaceChildren();
  $('netAdd').replaceChildren();
  netForm.hidden = true;
  inventory = await api('inventory');
  $('managers').hidden = !inventory.Managers?.length;
  $('managers').textContent = tr('Pengelola terdeteksi', 'Detected managers') + ' · ' + (inventory.Managers || []).join(', ');
  drawNetwork();
}

$('netRefresh').onclick = run(load);
$('netClose').onclick = () => { netForm.hidden = true; };
$('override').onchange = () => { if (inventory) drawNetwork(); };
