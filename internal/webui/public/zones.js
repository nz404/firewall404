'use strict';

// All changes stay in this local draft until the administrator reviews it.
function drawZones(draft, reservePPP = false) {
  const box = $('zonePanel');
  const writable = admin() && !state.pending;
  const saved = state.zones;
  const members = new Map();
  const names = new Set(['WAN', 'LAN', 'DMZ']);
  for (const link of inventory.Links) {
    if (link.Name !== 'lo' && link.Owner !== 'kernel') members.set(link.Name, '');
  }
  if (writable && !saved && state.zoneDraft) {
    for (const [dev, name] of Object.entries(state.zoneDraft))
      if (members.has(dev) && names.has(name)) members.set(dev, name);
  }
  for (const group of saved?.groups || []) {
    names.add(group.name);
    for (const dev of group.interfaces) members.set(dev, group.name);
  }
  const policies = structuredClone(saved?.policies || []);
  const rules = structuredClone(saved?.rules || []);
  if (writable && draft) rules.unshift(draft);
  function logging(row, key, title) {
    const label = el('label', ''), box = document.createElement('input');
    box.type = 'checkbox';
    box.checked = !!row[key];
    box.disabled = !writable;
    box.onchange = () => { row[key] = box.checked; };
    label.append(box, title);
    return label;
  }
  const defaults = { logDefaults: saved?.logDefaults };
  const enabled = document.createElement('input');
  enabled.type = 'checkbox';
  enabled.id = 'zoneEnabled';
  enabled.checked = !!saved?.enabled;
  enabled.disabled = !writable;
  const toggle = el('label', '');
  toggle.append(enabled, tr('Aktifkan filter zona', 'Enable zone filtering'));
  const status = el('span', saved?.enabled ? tr('Aktif', 'Enabled') : tr('Nonaktif', 'Disabled'));
  status.className = 'badge ' + (saved?.enabled ? 'active' : 'off');
  const header = el('div', '');
  header.className = 'ruleTitle';
  header.append(el('h3', tr('Zona interface', 'Interface zones')), status);
  const custom = el('div', '');
  custom.className = 'actions';
  const devices = el('div', '');
  devices.className = 'linuxInputs';
  const policyList = el('div', ''), ruleList = el('div', '');
  box.replaceChildren(header, toggle, el('p', tr(
    'WAN memblokir koneksi baru ke HOST dan jaringan lain. LAN ke WAN diizinkan. Pasangan zona berbeda lainnya diblokir. HOST berarti gateway ini.',
    'WAN blocks new connections to HOST and other networks. LAN to WAN is allowed. Other distinct zone pairs are blocked. HOST means this gateway.')),
    el('small', tr(
      'Akses manajemen, koneksi aktif dan protokol penting dilindungi. Rule zona pertama yang cocok berlaku sebelum kebijakan. Filter biasa masih bisa memblokir. Forwarding dan NAT diatur terpisah.',
      'Management access, established traffic and essential protocols are protected. The first matching zone rule takes priority over policies. Regular filters can still block traffic. Configure forwarding and NAT separately.')),
    el('small', tr('TCP dilindungi') + ' · ' + (state.protectedPorts || []).join(', ') + '. ' +
      tr('Periksa port SSH dan port depan reverse proxy sebelum menerapkan zona WAN.',
        'Check SSH and reverse proxy frontend ports before assigning WAN.')),
    el('h3', tr('Penempatan interface', 'Interface assignments')), devices, custom);

  toggle.after(logging(defaults, 'logDefaults', tr('Log keputusan default zona', 'Log default zone decisions')));

  function menu(parent, title, choices, value, onChange) {
    const label = el('label', title), select = document.createElement('select');
    for (const choice of choices) select.add(new Option(choice || tr('Tanpa zona', 'Unassigned'), choice));
    select.value = value;
    select.disabled = !writable;
    select.onchange = () => onChange(select.value);
    label.append(select);
    parent.append(label);
    return select;
  }
  function section(title, rows, list, isRule) {
    const bar = el('div', '');
    bar.className = 'bar';
    bar.append(el('h3', title));
    if (writable) bar.append(action(isRule ? tr('Tambah rule') : tr('Tambah kebijakan', 'Add policy'), () => {
      const active = [...new Set([...members.values()].filter(Boolean))];
      if (!active.length) throw Error(tr('Pilih zona untuk interface terlebih dahulu.', 'Assign an interface first.'));
      const item = { from: active[0], to: active[1] || 'HOST', action: 'drop' };
      if (isRule) Object.assign(item, { family: 'both', proto: 'tcp' });
      rows.push(item);
      render();
      list.lastElementChild.querySelector('select').focus();
    }));
    box.append(bar, list);
  }
  section(tr('Rule zona berurutan', 'Ordered zone rules'), rules, ruleList, true);
  section(tr('Kebijakan khusus', 'Policy overrides'), policies, policyList, false);

  function drawRows(rows, list, isRule) {
    list.replaceChildren();
    if (!rows.length) list.append(el('small', tr('Tidak ada data', 'No entries')));
    for (const [i, row] of rows.entries()) {
      const item = el('div', ''), controls = el('div', '');
      item.className = 'zoneRow';
      controls.className = 'actions';
      const field = (key, label, choices) => menu(item, label, choices, row[key], value => {
        row[key] = value;
        if (key === 'family' || key === 'proto') render();
      });
      field('from', tr('Dari', 'From'), names);
      field('to', tr('Ke', 'To'), ['HOST', ...names]);
      field('action', tr('Aksi'), ['drop', 'accept', 'reject']);
      if (isRule) {
        field('family', tr('Keluarga IP'), ['both', 'ipv4', 'ipv6']);
        field('proto', tr('Protokol'), ['tcp', 'udp', 'both', 'all']);
        const text = (key, title, placeholder) => {
          const label = el('label', title), input = document.createElement('input');
          input.value = row[key] || '';
          input.placeholder = placeholder;
          input.oninput = () => { row[key] = input.value.trim(); };
          input.disabled = !writable;
          label.append(input);
          item.append(label);
        };
        if (row.proto !== 'all') text('dport', tr('Port tujuan'), '443 / 8000-8010');
        else delete row.dport;
        if (row.family !== 'both') text('source', tr('Sumber', 'Source'), 'IP / CIDR');
        else delete row.source;
        if (writable && i) controls.append(action(tr('Naik', 'Move up'), () => {
          [rows[i - 1], rows[i]] = [rows[i], rows[i - 1]];
          render();
        }));
      }
      item.append(logging(row, 'logging', tr('Log langsung')));
      if (writable) controls.append(action(tr('Hapus', 'Delete'), () => {
        rows.splice(i, 1);
        render();
      }, true));
      if (writable) item.append(controls);
      list.append(item);
    }
  }

  function render() {
    devices.replaceChildren();
    for (const [dev, zone] of members) {
      if (saved?.wireguard?.some(s => s.name === dev)) { devices.append(el("small", dev + " · VPN (WireGuard)")); continue; }
      if (/^fwppp[0-7]$/.test(dev) && (!zone || zone==='WAN')) {
        menu(devices,dev+' · PPP WAN',['','WAN'],zone,value=>members.set(dev,value));
        continue;
      }
      const missing = !inventory.Links.some(l => l.Name === dev);
      const title = dev + (missing ? tr(' (tidak tersedia)', ' (unavailable)') : '');
      menu(devices, title, ['', ...names], zone, value => members.set(dev, value));
    }
    drawRows(rules, ruleList, true);
    drawRows(policies, policyList, false);
  }

  if (writable) {
    function reserve() {
      const dev=Array.from({length:8},(_,i)=>'fwppp'+i).find(n=>!members.has(n));
      if (!dev) throw Error(tr('Tidak ada slot PPP kosong','No free PPP slot'));
      members.set(dev,'WAN');
      return dev;
    }
    if (reservePPP) {
      const dev = reserve();
      header.after(el('strong', reservePPP + ' · ' + dev + ' — ' + tr(
        'Tinjau penetapan WAN dan aktifkan filter zona jika sesuai. Setelah konfirmasi, pilih tipe koneksi ini lagi.',
        'Review the WAN assignment and enable zone filtering if appropriate. After confirming, select this connection type again.')));
    } else {
      custom.append(action(tr('Tambahkan WAN PPP','Add PPP WAN'), () => { reserve(); render(); }));
    }
    const name = document.createElement('input');
    name.placeholder = tr('Nama zona baru', 'New zone name');
    name.setAttribute('aria-label', name.placeholder);
    name.maxLength = 24;
    custom.append(name, action(tr('Tambah zona', 'Add zone'), () => {
      const value = name.value.trim().toUpperCase();
      if (!/^[A-Z][A-Z0-9_-]{0,23}$/.test(value) || value === 'HOST' || names.has(value))
        throw Error(tr('Gunakan nama unik seperti GUEST_2.', 'Use a unique name such as GUEST_2.'));
      names.add(value);
      name.value = '';
      render();
      devices.querySelector('select')?.focus();
    }));
    const review = action(tr('Tinjau perubahan'), async () => {
      const groups = [];
      for (const name of names) {
        const interfaces = [...members].filter(([, zone]) => zone === name).map(([dev]) => dev);
        if (interfaces.length) groups.push({ name, interfaces });
      }
      if (!groups.length) throw Error(tr('Pilih minimal satu interface.', 'Assign at least one interface.'));
      const assigned = new Set(groups.map(g => g.name));
      for (const { from, to } of [...policies, ...rules]) {
        if (!assigned.has(from) || (to !== 'HOST' && !assigned.has(to)))
          throw Error(tr('Setiap zona yang dipakai perlu interface.', 'Assign an interface to each referenced zone.'));
      }
      const zones = { enabled: enabled.checked, groups, services: saved?.services, protection: saved?.protection, wireguard: saved?.wireguard, geoip: saved?.geoip, multiwan: saved?.multiwan, shaping: saved?.shaping, inspection: saved?.inspection, ha: saved?.ha, routing: saved?.routing };
      if (defaults.logDefaults) zones.logDefaults = true;
      if (rules.length) zones.rules = structuredClone(rules);
      if (policies.length) zones.policies = structuredClone(policies);
      await reviewChange('zones/preview', 'zones/apply', { zones }, tr('Terapkan zona', 'Apply zones'));
    });
    review.className = 'primary';
    review.id = 'zoneReview';
    box.append(el('small', tr('Hanya zona dengan interface yang disimpan. Untuk menonaktifkan filter, hapus centang di atas.',
      'Only assigned zones are saved. Uncheck the box above to disable filtering.')), review);
  }
  render();
  if (writable && draft) ruleList.querySelector('select').focus();
}
