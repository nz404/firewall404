'use strict';

async function drawShaping() {
  const box = $('shapePanel'), zones = structuredClone(state.zones), revision = state.revision;
  const devices = zones?.groups?.find(g => g.name === 'WAN')?.interfaces || [];
  const saved = zones?.shaping || [];
  const heading = el('div',''), badge = el('span', saved.length ? tr('Dikonfigurasi','Configured') : tr('Nonaktif','Off'));
  heading.className = 'ruleTitle';
  badge.className = 'badge ' + (saved.length ? 'active' : 'off');
  heading.append(el('h3', tr('Pembatasan trafik WAN · CAKE','WAN traffic shaping · CAKE')), badge);
  const status = el('div','');
  status.className = 'moduleStatus';
  box.replaceChildren(heading,status);
  async function refresh() {
    const report = await api('shaping');
    if (revision !== state.revision) return;
    const bar = el('div','');
    bar.className = 'bar';
    bar.append(el('strong',tr('Dukungan kernel','Kernel support')), action(tr('Segarkan status','Refresh status'),refresh));
    status.replaceChildren(bar);
    if (report.Modules?.length) status.append(el('small',tr('Terdeteksi','Detected') + ' · ' + report.Modules.join(', ')));
    if (report.Missing?.length) status.append(el('p', tr(
      'Modul belum terlihat. Kernel akan diperiksa saat penerapan.',
      'Some modules are not visible. The kernel will be checked during apply.') + ' ' + report.Missing.join(', ')));
    if (report.Error) {
      const warning = el('p',report.Error);
      warning.className = 'status';
      status.append(warning);
    }
    // Keep the confirmed values separate from unsaved edits in the form.
    for (const row of state.zones?.shaping || []) {
      const active = report.Active?.includes(row.device);
      const summary = el('div','');
      summary.className = 'actions';
      const tag = el('span', active ? tr('Aktif','Active') : tr('Periksa konfigurasi','Check configuration'));
      tag.className = 'badge ' + (active ? 'active' : 'off');
      const locale = language === 'id' ? 'id-ID' : 'en-GB';
      summary.append(el('strong',row.device), tag,
        el('span', 'Upload ' + row.upload.toLocaleString(locale) + ' kbit/s'),
        el('span', 'Download ' + row.download.toLocaleString(locale) + ' kbit/s'));
      status.append(summary);
    }
  }
  if (!zones?.enabled || !devices.length || state.pending) {
    box.append(el('p',tr('Pilih interface WAN di zona aktif dan konfirmasi perubahan terlebih dahulu.',
      'Assign a WAN interface in active zones and confirm pending changes first.')));
    return refresh();
  }
  box.append(el('p',tr(
    'Isi batas upload dan download dalam kbit/s. Misalnya, 50 Mbit/s berarti 50000 kbit/s. Mulai sedikit di bawah kapasitas koneksi. Download melewati IFB khusus.',
    'Enter upload and download limits in kbit/s. For example, 50 Mbit/s is 50000 kbit/s. Start slightly below link capacity. Downloads use a dedicated IFB.')),
    el('small',tr(
      'Pembagian per perangkat memperhitungkan NAT, berdasarkan sumber saat upload dan tujuan saat download. Qdisc khusus milik pengguna akan membatalkan pemasangan.',
      'Per-device fairness accounts for NAT, using source hosts on upload and destination hosts on download. A custom qdisc prevents installation.')));
  box.append(el('h4', tr('Batas per interface WAN', 'Limits per WAN interface')));
  const rows = new Map(saved.map(s => [s.device,s]));
  for (const name of devices) {
    const row = el('div',''), label = el('label',''), toggle = document.createElement('input');
    row.className = 'zoneRow';
    toggle.type = 'checkbox';
    toggle.checked = rows.has(name);
    label.append(toggle,name);
    row.append(label);
    const item = rows.get(name) || {device:name, upload:0, download:0, fair:false};
    const controls = [];
    for (const [key,title] of [['upload','Upload (kbit/s)'],['download','Download (kbit/s)']]) {
      const field = el('label',title), input = document.createElement('input');
      input.type='number';
      input.min=64;
      input.max=10000000;
      input.placeholder=key==='upload'?'10000':'50000';
      input.value=item[key] || '';
      input.oninput=()=>{item[key]=Number(input.value);};
      field.append(input);
      row.append(field);
      controls.push(input);
    }
    const fairness = el('label',''), check = document.createElement('input');
    check.type='checkbox';
    check.checked=item.fair;
    check.onchange=()=>{item.fair=check.checked;};
    controls.push(check);
    fairness.append(check,tr('Adil per perangkat (NAT)','Per-device fairness (NAT)'));
    row.append(fairness);
    toggle.onchange=()=>{
      if (toggle.checked) rows.set(name,item);
      else rows.delete(name);
      for (const control of controls) control.disabled=!toggle.checked;
    };
    toggle.onchange();
    box.append(row);
  }
  const bar = el('div','');
  bar.className = 'actions';
  const review = async items => {
    if (revision !== state.revision) throw Error(tr('Muat ulang','Reload'));
    const next = structuredClone(zones);
    if (items.length) {
      if (items.some(row => [row.upload,row.download].some(n => !Number.isInteger(n) || n<64 || n>10000000)))
        throw Error(tr('Gunakan 64–10000000 kbit/s untuk kedua arah.','Use 64–10000000 kbit/s for both directions.'));
      next.shaping = items;
    } else delete next.shaping;
    await reviewChange('zones/preview','zones/apply',{zones:next},tr('Terapkan CAKE','Apply CAKE'));
  };
  const apply = action(tr('Tinjau perubahan','Review changes'),()=>review([...rows.values()]));
  apply.className='primary';
  bar.append(apply);
  if (saved.length) bar.append(action(tr('Tinjau penonaktifan semua','Review turning all off'),()=>review([]),true));
  box.append(bar);
  await refresh();
}
