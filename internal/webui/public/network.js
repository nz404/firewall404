'use strict';

let inventory, category = 'Links';
const netForm = $('netForm');
const editable = (link) => admin() && !state.pending && link && link.Name !== 'lo' &&
  (link.Owner === 'Firewall 404' || $('override').checked);

async function reviewNetwork(change, secret, psk, pin) {
  return reviewChange('network/preview', 'network/apply', {network: change},
    tr('Terapkan perubahan jaringan', 'Apply network changes'), secret, psk, pin);
}

async function reviewChange(previewPath, applyPath, body, title, secret, psk, pin) {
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
  if (secret) body.network.uplink.secret=secret;
  if (pin) body.network.uplink.pin=pin;
  if (psk) body.network.uplink.psk=psk;
  try { await secure(applyPath, body, title); }
  finally { if (pin) delete body.network.uplink.pin; if (secret) delete body.network.uplink.secret; if (psk) delete body.network.uplink.psk; }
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

function editNetwork(kind, old = {}, target = '') {
  const box = $('netFields');
  box.replaceChildren();
  const title = {address:tr('Alamat IP','IP address'),route:tr('Rute','Route'),bridge:'Bridge',vlan:'VLAN',mtu:'MTU'};
  $('netTitle').textContent = (old.name ? 'Edit' : tr('Tambah', 'Add')) + ' · ' + title[kind] + (target ? ' · ' + target : '');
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
    if (target) return;
    const label = el('label', title);
    const menu = document.createElement('select');
    menu.name = key;
    menu.required = true;
    if (!old.name) menu.add(new Option(tr('Pilih interface','Select interface'), ''));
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
      category === 'ipv6' ? (kind === 'route' ? '::/0' : '2001:db8::1/64') : (kind === 'route' ? '0.0.0.0/0' : '192.0.2.1/24'));
    if (kind === 'route') {
      field('gateway', 'Gateway', category === 'ipv6' ? 'fe80::1' : '192.0.2.254');
      field('metric', 'Metric', '100', 0, 2147483647);
    }
  }
  netForm.hidden = false;
  box.querySelector('input,select').focus();
  netForm.onsubmit = run(async () => {
    const next = { kind, ...fields(netForm) };
    if (target) next[kind === 'vlan' ? 'parent' : 'name'] = target;
    if (kind === 'mtu') next.name = old.name;
    for (const k of ['metric', 'mtu', 'vlan']) if (k in next) next[k] = Number(next[k]);
    if (kind === 'route' && next.cidr.includes(':') && !next.metric) throw Error(tr('Metric IPv6 minimal 1', 'IPv6 metric must be at least 1'));
    if (old.boot) next.boot = true;
    if (['ipv4','ipv6'].includes(category) && (next.cidr.includes(':') !== (category === 'ipv6') ||
      next.gateway && next.gateway.includes(':') !== (category === 'ipv6')))
      throw Error(tr('Versi IP tidak sesuai halaman', 'IP version does not match this page'));
    if (kind === 'route' && old.name) return networkSteps({ ...old, remove: true }, next);
    await networkSteps(next);
  });
}

// Existing links receive addresses, routes and VLANs. New links have no
// implicit parent. The bridge API creates an empty bridge, never a port.
function interfaceCreator() {
  const target = $('interfaceTarget');
  const types = $('interfaceTypes');
  const hint = $('interfaceHint');
  const previous = target.value;
  const wan = state.zones?.enabled && state.zones.groups?.find(g => g.name === 'WAN');
  const links = inventory.Links.filter(l => l.Name !== 'lo');
  const devices = new Set([...links.map(l => l.Name), ...(wan?.interfaces || [])]);
  target.replaceChildren(new Option(tr('Pilih interface','Select interface'), ''),
    new Option(tr('+ Interface baru', '+ New interface'), ':new'));
  for (const name of devices) target.add(new Option(name, name));
  if (previous === ':new' || devices.has(previous)) target.value = previous;
  target.disabled = false;

  function update() {
    clearISPPassword();
    netForm.hidden = true;
    $('uplinkPanel').hidden = true;
    types.replaceChildren();
    const name = target.value;
    const create = name === ':new';
    const link = links.find(l => l.Name === name);
    if (!name) {
      hint.textContent = tr('Pilih interface untuk IP, rute, atau VLAN. Pilih Interface baru untuk Bridge, PPPoE, L2TP, PPTP, atau PPP.',
        'Select an interface for IP addresses, routes or VLANs. Choose New interface for Bridge, PPPoE, L2TP, PPTP or PPP.');
      return;
    }
    if (create) {
      const bridge = action('+ Bridge', () => {
        clearISPPassword();
        $('uplinkPanel').hidden = true;
        editNetwork('bridge');
      });
      bridge.dataset.kind = 'bridge';
      types.append(bridge);
      hint.textContent = tr('Bridge dibuat tanpa port. PPP menggunakan modem serial/USB.',
        'A new bridge has no ports. PPP uses a serial/USB modem.');
      if (target.ppp) target.ppp();
      return;
    }
    hint.textContent = link && !editable(link)
      ? tr('Interface dikelola pihak lain. Tinjau izin di bawah untuk mengubahnya.',
           'Externally managed interface. Review the override below before editing.')
      : '';
    if (link) {
      for (const [kind,label] of [['address',tr('Alamat IP','IP address')],['route',tr('Rute','Route')],['vlan','VLAN']]) {
        if (kind === 'vlan' && link.Type === 'vlan') continue;
        const b = action('+ ' + label, () => {
          clearISPPassword();
          editNetwork(kind, {}, name);
        });
        b.dataset.kind = kind;
        b.disabled = !editable(link);
        types.append(b);
      }
    }
    if (wan?.interfaces?.includes(name)) target.showWAN?.(name);
  }
  target.ppp = target.showWAN = null;
  target.onchange = () => {
    if ($('override').checked) {
      $('override').checked = false;
      drawNetwork();
    } else update();
  };
  update();
}

function pppModes(report) {
  return [
    ['pppoe','PPPoE',report.PPP,9],
    ['l2tp','L2TP',report.L2TP,10],
    ['pptp',tr('PPTP (tidak aman)','PPTP (insecure)'),report.PPTP,12],
    ['modem','PPP',report.Modem,13],
  ];
}

function pppChoices(choices, free, select) {
  const types = $('interfaceTypes');
  if ($('interfaceCreate').hidden || !admin() || state.pending) return;
  for (const [kind,label,available,number] of choices) {
    const b = action('+ ' + label, () => {
      netForm.hidden = true;
      clearISPPassword();
      if (free) return select(free, kind);
      // Keep the existing zone review transaction separate from dialing.
      drawZones(null, label);
      const zones = $('zonePanel');
      zones.hidden = false;
      $('uplinkPanel').hidden = true;
      $('interfaceTarget').disabled = true;
      for (const button of types.children) button.disabled = true;
      const cancel = action(tr('Batal','Cancel'), () => {
        zones.replaceChildren();
        drawNetwork();
        $('interfaceTarget').focus();
      });
      zones.prepend(cancel);
      $('zoneEnabled').focus();
    });
    b.dataset.kind = kind;
    if (!available) {
      b.disabled = true;
      b.append(el('small', tr('Tidak tersedia','Unavailable') + ' · ' + number));
    }
    types.append(b);
  }
  if (choices.some(([, , enabled]) => !enabled)) {
    $('interfaceHint').append(' ', tr('Instal modul sesuai nomor lewat ', 'Install missing modules by number with '),
      el('code','sudo firewall404-activate --modules'));
  }
}

function drawNetwork() {
  netForm.hidden = true;
  $('overrideWarning').hidden = !$('override').checked;
  $('inventoryPanel').hidden = ['Zones', 'Services', 'Protection', 'WireGuard', 'GeoIP', 'Uplinks', 'MultiWAN', 'HA', 'Routing', 'Inspection', 'Shaping'].includes(category);
  $('servicePanel').hidden = category !== 'Services' || !admin();
  $('protectionPanel').hidden = category !== 'Protection' || !admin();
  $('zonePanel').hidden = category !== 'Zones';
  $('wgPanel').hidden = category !== 'WireGuard' || !admin();
  $('geoPanel').hidden = category !== 'GeoIP' || !admin();
  const family = ['ipv4','ipv6'].includes(category);
  const common = category === 'Links' && location.hash === '#/interfaces/overview';
  $('interfaceCreate').hidden = !common || !admin() || !!state.pending;
  const manage = !$('interfaceCreate').hidden;
  if (manage) {
    $('interfaceCreate').append($('override').parentElement, $('overrideWarning'), netForm);
    interfaceCreator();
  } else {
    $('netList').before($('override').parentElement, $('overrideWarning'), netForm);
  }
  $('uplinkPanel').hidden = !(family || common) || !admin();
  if (!$('uplinkPanel').hidden) run(() => drawUplinks(family ? category : ''))();
  if (manage) $('uplinkPanel').hidden = true;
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
  if (admin() && !state.pending && family) {
    const kinds = ['address','route'];
    const labels = { address: tr('Alamat IP', 'IP address'), route: tr('Rute', 'Route') };
    for (const kind of kinds) {
      const b = action('+ ' + labels[kind], () => editNetwork(kind));
      b.disabled = !canSelect;
      add.append(b);
    }
  }
  const list = $('netList');
  list.replaceChildren();
  const rows = family ? [...(inventory.Addresses || []),...(inventory.Routes || [])]
    .filter(r => r.Step.cidr.includes(':') === (category === 'ipv6')) : inventory[category] || [];
  const title = family ? tr('Alamat dan rute','Addresses and routes') : tr('Interface jaringan','Network interfaces');
  $('inventoryTitle').textContent = title + ' · ' + rows.length;
  const locale = language === 'id' ? 'id-ID' : 'en-GB';
  for (const row of rows) {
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
      detail.append(el('span', (route ? tr('Rute','Route') : tr('Alamat','Address')) + ' · ' + (row.Origin || 'n/a')));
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
  $('interfaceCreate').hidden = true;
  $('interfaceTarget').replaceChildren();
  $('netList').replaceChildren();
  $('netAdd').replaceChildren();
  netForm.hidden = true;
  inventory = await api('inventory');
  $('managers').hidden = !inventory.Managers?.length;
  $('managers').textContent = tr('Pengelola terdeteksi', 'Detected managers') + ' · ' + (inventory.Managers || []).join(', ');
  drawNetwork();
}

async function drawUplinks(family) {
  const current = location.hash;
  const ipv6 = family === 'ipv6';
  const box = $('uplinkPanel'), revision = state.revision;
  const names = state.zones?.enabled && state.zones.groups?.find(g => g.name === 'WAN')?.interfaces;
  box.replaceChildren(el('p', tr('Pilih port Ethernet khusus WAN di Assignments & Zones. Profil lain tidak akan ditimpa.',
    'Assign a dedicated Ethernet port to WAN in Assignments & Zones. Existing connections are left alone.')));
  const setup=el('a',tr('Tambah interface di Ikhtisar','Add interface in Overview'));
  setup.href='#/interfaces/overview';
  if (family && !ipv6 && !state.pending) box.append(setup);
  if (family && !names?.length) {
    box.append(el('small',tr('Tipe WAN tidak didukung tanpa zona WAN aktif.', 'WAN configuration unsupported without an active WAN zone.')));
    return;
  }
  const request = box.firstChild;
  const report = await api('uplinks');
  if (current !== location.hash || !admin() || revision !== state.revision || request !== box.firstChild) return;
  const slot = name => /^fwppp[0-7]$/.test(name);
  const free = (names || []).find(name => slot(name) &&
    !report.Profiles?.some(p => p.Profile.device === name) &&
    !inventory.Links.some(l => l.Name === name));
  const choices = pppModes(report);
  const picker = !family && !$('interfaceCreate').hidden ? $('interfaceTarget') : null;
  if (picker) {
    picker.ppp = () => pppChoices(choices, free, (device, kind) => {
      picker.showWAN(device,kind);
      body.querySelector('[name=pppMode]')?.focus();
    });
    if (picker.value === ':new') picker.ppp();
  }
  if (!names?.length) return;
  if (report.Error && !names.some(slot)) {
    box.append(el('strong', tr('NetworkManager tidak tersedia. Periksa nmcli dan layanan NetworkManager.',
      'WAN configuration unsupported. Check nmcli and the NetworkManager service.')));
    if (!picker) return;
    picker.showWAN = () => { box.hidden = false; };
    if (names.includes(picker.value)) picker.showWAN();
    return;
  }
  const messages = {
    'Waiting for PPPoE. Check carrier, VLAN, AC and ISP credentials':'Menunggu PPPoE. Periksa kabel, VLAN, AC dan akun ISP',
    'Modem connected':'Modem terhubung',
    'Modem unavailable. Check port ownership and device':'Modem tidak tersedia. Periksa perangkat dan penggunaan port',
    'SIM locked or PIN rejected. Check attempts before retrying':'SIM terkunci atau PIN ditolak. Periksa sisa percobaan sebelum mencoba lagi',
    'Modem dial failed. Check APN, signal and dial number':'Panggilan modem gagal. Periksa APN, sinyal dan nomor dial',
    'Waiting for modem. Check serial port, SIM and APN':'Menunggu modem. Periksa port serial, SIM dan APN',
    'PPPoE connected':'PPPoE terhubung',
    'L2TP connected':'L2TP terhubung',
    'PPTP connected':'PPTP terhubung',
    'Waiting for PPTP. Check TCP 1723, GRE, MS-CHAPv2 and MPPE support':'Menunggu PPTP. Periksa TCP 1723, GRE, MS-CHAPv2 dan dukungan MPPE',
    'Waiting for L2TP. Check the base WAN, server, IPsec and ISP credentials':'Menunggu L2TP. Periksa WAN dasar, server, IPsec dan akun ISP',
    'ISP authentication failed. Check username and password':'Autentikasi ISP gagal. Periksa nama pengguna dan kata sandi',
    'Check PPP plugin and kernel support':'Periksa plugin PPP dan dukungan kernel',
    'PPP negotiation failed. Check ISP settings and carrier':'Negosiasi PPP gagal. Periksa pengaturan ISP dan sambungan',
    'Link DNS unavailable. Check systemd-resolved':'DNS koneksi tidak tersedia. Periksa systemd-resolved',
    'WAN change requested':'Perubahan WAN diminta',
    'WAN profile disconnected':'Profil WAN terputus',
    'Waiting for address configuration':'Menunggu pengaturan alamat IP',
    'Restoring previous WAN profile':'Memulihkan profil WAN sebelumnya',
    'WAN configuration verified':'Konfigurasi WAN terverifikasi',
    'Check the Ethernet cable and carrier':'Periksa kabel dan sinyal Ethernet',
    'Address configuration expired':'Masa berlaku alamat IP habis',
    'DHCP failed. Check the upstream server and VLAN':'DHCP gagal. Periksa server DHCP dan VLAN',
    'WAN not connected. Check carrier, DHCP and addressing':'WAN belum terhubung. Periksa kabel, DHCP, dan alamat IP',
    'WAN missing requested gateway':'Gateway WAN yang diminta tidak ditemukan',
    'WAN missing requested address family':'Alamat IPv4 atau IPv6 yang diminta belum tersedia',
    'WAN MAC clone not active':'Klon MAC belum aktif'
  };
  const message = value => tr(messages[value] || value,value);
  const choose = el('select',''), label = el('label','Interface'), body = el('div','');
  for (const name of names) choose.add(new Option(name, name));
  if (names.includes(box.dataset.device)) choose.value = box.dataset.device;
  label.append(choose);
  box.replaceChildren(label,body);
  if (family && !ipv6 && !state.pending && !names.some(slot)) box.append(setup);
  let selectedPPP='';
  choose.onchange = () => {selectedPPP='';render();};
  if (picker) {
    label.hidden = true;
    picker.showWAN = (name,kind='') => {
      choose.value = name;
      selectedPPP = kind;
      box.hidden = false;
      render();
    };
    if (names.includes(picker.value)) picker.showWAN(picker.value);
  } else render();

  function render() {
    const device = box.dataset.device = choose.value;
    const link = inventory.Links.find(l => l.Name === device);
    const saved = report.Profiles?.find(p => p.Profile.device === device);
    const d = report.Devices?.[device], online = saved?.Online;
    const owned = online && d?.UUID === saved.ID;
    const ready = owned && d.State === 100;
    const ppp=slot(device) && (!saved || ['pppoe','l2tp','pptp','modem'].includes(saved.Profile.mode));
    const modeName=saved?.Profile.mode || selectedPPP || (report.PPP?'pppoe':report.L2TP?'l2tp':report.PPTP?'pptp':report.Modem?'modem':'pppoe');
    const modem=modeName==='modem', pptp=modeName==='pptp', l2=pptp || modeName==='l2tp';
    const protocol=modem?'PPP':pptp?'PPTP':l2?'L2TP':'PPPoE';
    const busy = ppp ? !!link && !online : !d || (!owned && (d.State !== 30 || d.UUID));
    const heading = el('div',''), badge = el('span', ready ? tr('Terhubung','Connected') :
      owned ? tr('Menghubungkan','Connecting') : busy ? tr('Tidak tersedia','Unavailable') : tr('Terputus','Disconnected'));
    heading.className = 'ruleTitle';
    badge.className = 'badge ' + (ready ? 'active' : 'off');
    heading.append(el('h3',device + ' · ' + (ppp ? protocol : link?.MAC || 'Ethernet')),badge);
    const stats = el('div','');
    stats.className = 'zoneRow';
    const addresses = values => values?.filter(a => a.includes(':') === ipv6).join(', ');
    if (family) {
      heading.firstChild.textContent = 'WAN · ' + device;
      const assigned = addresses(d?.IP);
      badge.textContent = assigned ? tr('Alamat aktif','Address assigned') : 'n/a';
      badge.className = 'badge ' + (assigned ? 'active' : 'off');
      for (const [key,value] of [['IP',assigned],['Gateway',addresses(d?.Gateway)],['DNS',addresses(d?.DNS)],['MTU',link?.MTU]]) {
        const item = el('div','');
        item.append(el('small',key),el('div',value || 'n/a'));
        stats.append(item);
      }
    }
    body.replaceChildren(heading);
    if (family) body.append(stats);
    if (ppp && link) {
      const since=report.Since?.[device];
      body.append(el('p','RX '+(link.RX ?? 'n/a')+' B / TX '+(link.TX ?? 'n/a')+' B · '+tr('Durasi','Uptime')+' '+(since ? Math.max(0,Math.floor((Date.now()-since)/1000))+' s':'n/a')));
    }
    if (ppp && (ipv6 || !(modem?report.Modem:pptp?report.PPTP:l2?report.L2TP:report.PPP) || busy)) {
      body.append(el('p',ipv6 ? tr('IPv6 lewat PPP belum didukung.', 'IPv6 over PPP is unsupported.') :
        busy ? tr('Nama interface sedang dipakai.', 'Interface name already in use.') :
        tr('Modul belum tersedia. Jalankan firewall404-activate --modules, pilih 9 untuk PPPoE, 10 untuk L2TP, 12 untuk PPTP atau 13 untuk modem.', 'Unsupported module. Run firewall404-activate --modules and choose 9 for PPPoE, 10 for L2TP, 12 for PPTP or 13 for a modem.')));
      if (online && !state.pending) body.append(action(tr('Putuskan','Disconnect'),() =>
        reviewNetwork({uplink:{action:'disconnect',profile:saved.Profile}}),true));
      return;
    }
    if (d?.Reason) body.append(el('strong',message(d.Reason)));
    if (owned && !ready) body.append(el('p',tr('Segarkan status. Tunggu alamat IP sebelum konfirmasi.',
      'Refresh status and wait for an IP address before confirming.')));
    if (busy) body.append(el('p',tr('Gunakan port Ethernet NetworkManager yang bebas dan tersambung ke jaringan.',
      'Use a disconnected NetworkManager Ethernet port with carrier and no other profile in use.')));
    const events = el('details','');
    events.append(el('summary',tr('Log koneksi','Connection log')));
    for (const event of report.Events || []) if (event.Device === device)
      events.append(el('p',new Date(event.At).toLocaleString()+' · '+message(event.Message)));
    if (events.children.length === 1) events.append(el('p',tr('Belum ada aktivitas','No recent events')));
    const disconnect = () => action(tr('Putuskan','Disconnect'),() =>
      reviewNetwork({uplink:{action:'disconnect',profile:saved.Profile}}),true);
    if (state.pending || busy) {
      if (!state.pending && online && d && !d.UUID) body.append(disconnect());
      body.append(events);
      return;
    }
    const other = saved?.[ipv6 ? 'V4' : 'V6'];
    const u = saved?.[ipv6 ? 'V6' : 'V4'] || {mode:ipv6 ? 'disabled' : 'dhcp', metric:100, default:true};
    if (!ppp && family && saved && !online) {
      body.append(el('p',tr('Sambungkan profil di Ikhtisar dahulu.', 'Connect this profile in Overview first.')));
      return;
    }
    if (!ppp && !family && !saved) {
      body.append(el('p',tr('Buat profil di IPv4 atau IPv6.', 'Create a profile under IPv4 or IPv6.')));
      return;
    }
    const form = el('form',''), base = el('div',''), more = el('details',''), advanced = el('div','');
    base.className = advanced.className = 'zoneRow';
    function input(row,key,title,value,placeholder,range) {
      const label = el('label',title), control = el('input','');
      control.name = key;
      if (range) { control.type='number'; [control.min,control.max]=range; }
      control.value = value || '';
      control.placeholder = placeholder;
      label.append(control);
      row.append(label);
      return control;
    }
    function toggle(row,key,title,checked) {
      const label = el('label',''), control = el('input','');
      label.className = 'uplinkToggle';
      control.name = key;
      control.type = 'checkbox';
      control.checked = !!checked;
      label.append(control,document.createTextNode(title));
      row.append(label);
      return control;
    }
    const buttons = el('div',''), submit = el('button',tr('Simpan','Save'));
    buttons.className='actions';
    submit.className='primary';
    buttons.append(submit);
    if (ppp) {
      const p=saved?.Profile || {};
      const kind=el('select',''), title=el('label',tr('Tipe koneksi','Connection type'));
      kind.name='pppMode';
      for (const [value,name,enabled] of choices) {
        const option=new Option(name+(enabled?'':tr(' · tidak didukung',' · unsupported')),value);
        option.disabled=!enabled;
        kind.add(option);
      }
      kind.value=modeName;
      kind.disabled=!!saved;
      kind.onchange=()=>{selectedPPP=kind.value;render();};
      title.append(kind);
      base.append(title);
      const parent=el('select',''), label=el('label',tr('Port atau VLAN','Port or VLAN'));
      parent.name='parent';
      parent.required=!modem;
      label.hidden=modem;
      parent.add(new Option(tr('Pilih interface','Select interface'),''));
      for (const l of inventory.Links) {
        if ((!l2 || names.includes(l.Name)) && l.Name!=='lo' && (['device','veth'].includes(l.Type) || l.Type==='vlan' && l.Owner==='Firewall 404') && !slot(l.Name))
          parent.add(new Option(l.Name,l.Name));
      }
      parent.value=p.parent || '';
      parent.disabled=!!online || modem;
      label.append(parent);
      base.append(label);
      let serial,apn,dial,pin;
      if (modem) {
        serial=input(base,'serial',tr('Port serial','Serial port'),p.serial,'/dev/ttyUSB0');
        serial.disabled=!!online;
        apn=input(base,'apn','APN',p.apn,'internet');
        dial=input(base,'dial',tr('Nomor dial','Dial number'),p.dial||'*99#','*99***1#');
        serial.required=apn.required=dial.required=true;
        apn.maxLength=100;
        pin=input(base,'simPIN',tr('PIN SIM sekali pakai','One-time SIM PIN'),'',tr('Opsional','Optional'));
        pin.type='password';pin.autocomplete='new-password';pin.pattern='[0-9]{4,8}';pin.maxLength=8;
      }
      const user=input(base,'user',tr('Nama pengguna ISP','ISP username'),p.user,'user@isp');
      user.required=!modem;
      const pass=input(base,'ispPassword',tr('Kata sandi ISP','ISP password'),'',saved?tr('Kosongkan untuk mempertahankan','Leave blank to keep'):'');
      pass.type='password';
      pass.autocomplete='new-password';
      pass.required=!saved;
      const service=input(base,'service',tr('Nama layanan','Service name'),p.service,tr('Opsional','Optional'));
      const ac=input(base,'ac',tr('Nama AC','AC name'),p.ac,tr('Opsional','Optional'));
      for (const field of [user,pass,service,ac]) field.maxLength=127;
      service.parentElement.hidden=ac.parentElement.hidden=l2 || modem;
      const server=input(base,'server',tr('IPv4 server '+protocol,protocol+' server IPv4'),p.server,'198.51.100.1');
      server.parentElement.hidden=!l2;
      server.required=l2;
      const useIKE=toggle(base,'ipsec',report.IPsec?'IPsec (IKEv1 PSK)':tr('IPsec · tidak didukung','IPsec · unsupported'),p.ipsec);
      useIKE.parentElement.hidden=!l2 || pptp;
      useIKE.disabled=pptp || !report.IPsec;
      const key=input(base,'ispPSK','IPsec PSK','',saved?tr('Kosongkan untuk mempertahankan','Leave blank to keep'):'');
      key.type='password';key.autocomplete='new-password';key.minLength=8;key.maxLength=128;
      const risk=toggle(base,'acceptPPTP',tr('Saya memahami risiko PPTP','I understand the risks of PPTP'),false);
      risk.parentElement.hidden=risk.disabled=!pptp;
      risk.required=pptp;
      const warning=el('strong',pptp?tr('PPTP tidak aman meski memakai MPPE. Gunakan hanya untuk ISP lama.', 'PPTP is insecure even with MPPE. Use only for a legacy ISP.'):tr('L2TP tanpa IPsec tidak mengenkripsi trafik.', 'L2TP without IPsec does not encrypt traffic.'));
      form.append(warning);
      const syncKey=()=>{
        key.parentElement.hidden=key.disabled=!l2 || !useIKE.checked;
        if (key.disabled) key.value='';
        warning.hidden=!l2 || useIKE.checked;
        key.required=!key.disabled && (!p.ipsec || !!pass.value);
        pass.required=!modem && (!saved || l2 && (!!key.value || server.value!==p.server || !!p.ipsec!==useIKE.checked));
      };
      useIKE.onchange=server.oninput=pass.oninput=key.oninput=syncKey;
      syncKey();
      const defaultMTU=modem?1500:l2?1380:1492;
      const mtu=input(advanced,'mtu','MTU',p.mtu||defaultMTU,String(defaultMTU),[1280,modem?1500:l2?1400:1492]);
      const mru=input(advanced,'mru','MRU',p.mru||defaultMTU,String(defaultMTU),[1280,modem?1500:l2?1400:1492]);
      const clone=input(advanced,'clone',tr('Klon MAC','MAC clone'),p.clone,'02:00:00:00:00:01');
      clone.parentElement.hidden=l2 || modem;
      clone.disabled=!!online || l2 || modem;
      const mss=toggle(advanced,'mss','MSS clamping',p.mss);
      const retry=toggle(advanced,'reconnect',tr('Sambung ulang otomatis','Auto reconnect'),p.reconnect);
      const route=toggle(advanced,'default',tr('Rute default','Default route'),p.default??true);
      const metric=input(advanced,'metric',tr('Metrik','Metric'),p.metric||100,'100',[1,65535]);
      mtu.required=mru.required=metric.required=true;
      const auto=toggle(advanced,'autoDNS',tr('DNS dari ISP','Provider DNS'),!p.dns);
      const dns=input(advanced,'dns','DNS',p.dns,'1.1.1.1, 9.9.9.9');
      auto.onchange=()=>{dns.parentElement.hidden=dns.disabled=auto.checked;dns.required=!auto.checked;};
      auto.onchange();
      more.append(el('summary',tr('Lanjutan','Advanced')),advanced);
      form.append(base,more,el('small',modem ? tr('Gunakan port data khusus. PIN salah mengurangi sisa percobaan SIM. PIN tidak dipakai ulang. Masukkan ulang sandi jika mengganti port, APN, nomor atau akun.', 'Use a dedicated data port. A wrong PIN costs a SIM attempt. PINs are not reused. Re-enter your password when changing port, APN, dial number or account.') : pptp ? tr('Pilih WAN aktif. Server harus mendukung MS-CHAPv2 dan MPPE 128-bit.', 'Choose an active WAN. The server must support MS-CHAPv2 and 128-bit MPPE.') : l2 ? tr('Pilih WAN yang terhubung. Perubahan akun atau server memerlukan sandi dan PSK baru jika IPsec aktif.', 'Choose an active base WAN. Re-enter credentials including the PSK when changing the account or server.') : tr('Gunakan port khusus yang aktif. Buat VLAN dahulu jika diperlukan. DNS memerlukan systemd-resolved.',
        'Use a dedicated, up port. Create the VLAN first if needed. Link DNS requires systemd-resolved.')));
      form.addEventListener('invalid',e=>{if(more.contains(e.target))more.open=true;},true);
      submit.textContent=online ? tr('Sambung ulang','Reconnect') : tr('Sambungkan','Connect');
      if (online) buttons.append(disconnect());
      form.onsubmit=run(async()=>{
        const secret=pass.value, psk=key.value, sim=pin?.value;
        if (pin) pin.value='';
        pass.value=key.value='';
        const profile={device,mode:kind.value,parent:parent.value,user:user.value,service:service.value,ac:ac.value,
          mtu:Number(mtu.value),mru:Number(mru.value),clone:clone.value.trim().toLowerCase(),mss:mss.checked,reconnect:retry.checked,
          default:route.checked,metric:Number(metric.value),dns:auto.checked?'':dns.value.split(',').map(s=>s.trim()).join(',')};
        if (modem) Object.assign(profile,{serial:serial.value,apn:apn.value,dial:dial.value});
        const changed=modem && ['serial','apn','dial','user'].some(k=>(p[k]||'')!==profile[k]);
        if (l2) Object.assign(profile,{server:server.value.trim(),ipsec:useIKE.checked});
        await reviewNetwork({uplink:{action:online?'reconnect':'connect',profile,replaceSecret:!!secret || changed,...(pptp?{acceptPPTP:risk.checked}:{})}},secret,psk,sim);
      });
    } else if (!family) {
      const shared = saved.Profile;
      const mtu = input(base,'mtu','MTU',shared.mtu,tr('Otomatis','Automatic'),[1280,9216]);
      const clone = input(base,'clone',tr('Klon MAC','MAC clone'),shared.clone,'02:00:00:00:00:01');
      const mss = toggle(base,'mss','MSS clamping',shared.mss);
      const retry = toggle(base,'reconnect',tr('Sambung ulang otomatis','Auto reconnect'),shared.reconnect);
      submit.textContent = online ? tr('Sambung ulang','Reconnect') : tr('Sambungkan','Connect');
      if (online) buttons.append(disconnect());
      form.append(base,el('small',tr('Kontrol ini berlaku untuk IPv4 dan IPv6.', 'These controls affect both IPv4 and IPv6.')));
      form.onsubmit = run(() => reviewNetwork({uplink:{action:online ? 'reconnect' : 'connect',
        profile:{...shared,mtu:Number(mtu.value),clone:clone.value.trim().toLowerCase(),mss:mss.checked,reconnect:retry.checked}}}));
    } else {
      const mode = el('select',''), type = el('label',tr('Tipe koneksi','Connection type'));
      mode.name='mode';
      mode.add(new Option(ipv6 ? 'DHCPv6 + RA' : 'DHCP','dhcp'));
      mode.add(new Option(tr('Statis','Static'),'static'));
      mode.add(new Option(tr('Nonaktif','Disabled'),'disabled'));
      const extra = ipv6 ? ['SLAAC','Track Interface','Router Advertisement (server)'].map(name=>[name,name,false]) : choices;
      for (const [kind,label,available] of extra) {
        const name = kind === 'modem' ? 'PPP' : kind === 'pptp' ? 'PPTP' : label;
        const option = new Option(label+' · '+(available ? tr('Tambah di Ikhtisar','Add in Overview') : tr('tidak didukung','unsupported')),name);
        const target = available && free;
        if (target) {
          option.text=label+' · '+target;
          mode.addEventListener('change',()=>{
            if (mode.value!==name) return;
            selectedPPP=kind;
            choose.value=target;
            render();
            const port=body.querySelector('[name=parent]');
            if (port && kind !== 'modem') port.value=device;
          });
        }
        option.disabled=!target;
        mode.add(option);
      }
      mode.value=u.mode;
      type.append(mode);
      base.append(type);
      const addr = input(base,'address',tr('IP / prefiks','IP / prefix'),u.address,ipv6?'2001:db8::10/64':'192.0.2.10/24');
      const gw = input(base,'gateway','Gateway',u.gateway,ipv6?'fe80::1':'192.0.2.1');
      const pd = input(base,'pd',tr('Delegasi prefiks (opsional)','Prefix delegation hint'),u.pd,'56',[1,64]);
      const hint = el('small',tr('Permintaan delegasi prefiks bergantung pada NetworkManager dan ISP. Tidak mengatur LAN.',
        'Prefix delegation depends on NetworkManager and your ISP. LAN settings stay unchanged.'));
      const auto = toggle(advanced,'autoDNS',tr('DNS dari ISP','Provider DNS'),!u.dns && !u.suppressDNS);
      const dns = input(advanced,'dns','DNS',u.dns,ipv6?'2001:db8::53':'1.1.1.1, 9.9.9.9');
      const route = toggle(advanced,'default',tr('Rute default','Default route'),u.mode==='disabled' || u.default);
      const metric = input(advanced,'metric',tr('Metrik','Metric'),u.metric || 100,'100',[1,65535]);
      metric.required=true;
      const stop = el('small',tr('Gunakan Ikhtisar untuk memutus seluruh koneksi.', 'Use Overview to disconnect the entire link.'));
      function sync() {
        const dynamic = mode.value === 'dhcp', disabled = mode.value === 'disabled';
        for (const [field,visible] of [[addr,!dynamic],[gw,!dynamic && route.checked],[pd,dynamic && ipv6],
          [auto,dynamic],[dns,!dynamic || !auto.checked]]) {
          field.parentElement.hidden = field.disabled = disabled || !visible;
        }
        more.hidden = metric.disabled = disabled;
        addr.required = !addr.disabled;
        gw.required = !gw.disabled;
        dns.required = dynamic && !auto.checked && !u.suppressDNS;
        hint.hidden = pd.disabled;
        submit.disabled = disabled && (!other || other.mode === 'disabled' || u.mode==='disabled');
        stop.hidden = !submit.disabled || !online;
      }
      form.onchange = sync;
      sync();
      more.append(el('summary',tr('Lanjutan','Advanced')),advanced);
      form.append(base,hint,more,stop);
      form.addEventListener('invalid',e => { if (more.contains(e.target)) more.open = true; },true);
      form.onsubmit = run(async () => {
        const ip = {family,mode:mode.value};
        if (!metric.disabled) Object.assign(ip,{metric:Number(metric.value),default:route.checked});
        if (!addr.disabled) ip.address=addr.value.trim();
        if (!gw.disabled) ip.gateway=gw.value.trim();
        if (!dns.disabled) ip.dns=dns.value.split(',').map(s => s.trim()).join(',');
        if (mode.value==='dhcp' && !auto.checked && !ip.dns && u.suppressDNS) ip.suppressDNS=true;
        if (!pd.disabled) ip.pd=Number(pd.value);
        await reviewNetwork({uplink:{action:'family',profile:{device},ip}});
      });
    }
    form.append(el('small',tr('Periksa akses SSH dan panel sebelum konfirmasi dalam 120 detik.',
      'Check SSH and dashboard access before confirming within 120 seconds.')),buttons);
    body.append(form,events);
  }
}

$('netRefresh').onclick = run(load);
$('netClose').onclick = () => { netForm.hidden = true; };
$('override').onchange = () => { if (inventory) drawNetwork(); };
