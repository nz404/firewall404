'use strict';

function drawGeo() {
  const box = $('geoPanel'), zones = structuredClone(state.zones), revision = state.revision;
  const saved = zones?.geoip;
  const title = el('div', '');
  title.className = 'ruleTitle';
  const badge = el('span', saved ? tr('Aktif', 'Enabled') : tr('Nonaktif', 'Off'));
  badge.className = 'badge ' + (saved ? 'active' : 'off');
  title.append(el('h3', tr('Blokir per negara', 'Country blocking')), badge);
  const credit = el('a', 'IP Geolocation by DB-IP');
  credit.href = 'https://db-ip.com/';
  const license = el('a', 'CC BY 4.0');
  license.href = 'https://creativecommons.org/licenses/by/4.0/';
  const foot = el('small', '');
  for (const a of [credit, license]) { a.target = '_blank'; a.rel = 'noopener noreferrer'; }
  foot.append(credit, ' · ', license, tr(' · Rentang pilihan dari CSV bulanan', ' · Selected ranges from the monthly CSV'));
  box.replaceChildren(title, foot);
  if (!zones?.enabled || state.pending) {
    box.append(el('p', tr('Aktifkan zona dan konfirmasi perubahan dahulu.', 'Enable zones and confirm pending changes first.')));
    return;
  }
  if (saved) {
    const summary = el('dl', '');
    summary.className = 'geoSummary';
    for (const [name, value] of [
      [tr('Zona', 'Zone'), saved.zone],
      [tr('Arah', 'Direction'), saved.direction === 'out' ? tr('Keluar','Outbound') : tr('Masuk','Inbound')],
      [tr('Negara', 'Countries'), saved.countries.split(',').join(', ')],
      ['DB-IP', saved.month],
      [tr('Rentang', 'Ranges'), saved.count.toLocaleString(language === 'id' ? 'id-ID' : 'en-GB')],
    ]) {
      const item = el('div', '');
      item.append(el('dt', name), el('dd', value));
      summary.append(item);
    }
    box.append(summary);
    if (saved.month !== new Date().toISOString().slice(0,7)) {
      const warning = el('p', tr('Data bulan sebelumnya masih aktif. Tinjau pembaruan.', 'An older release is active. Review an update.'));
      warning.className = 'geoWarning';
      box.append(warning);
    }
  }
  box.append(el('p', tr(
    'Masuk memeriksa IP sumber di interface masuk. Keluar memeriksa IP tujuan di interface keluar. Berlaku untuk koneksi baru gateway dan trafik yang diteruskan. Lokasi IP bisa keliru, terutama melalui VPN atau proxy.',
    'Inbound checks source addresses on the ingress interface. Outbound checks destination addresses on the egress interface. Applies to new gateway and forwarded connections. Locations may be inaccurate, especially with proxies or VPNs.')));
  box.append(el('small', tr('Pengecualian mencakup SSH, port manajemen, IP admin dan allowlist.', 'Exemptions include SSH, management ports, the admin IP and the allowlist.')));
  if (/(^|,)\s*(0\.0\.0\.0|::)\/0\s*(,|$)/.test(state.allowlist || ''))
    box.append(el('strong', tr('Allowlist /0 mengecualikan seluruh keluarga IP tersebut. Tinjau akses panel terlebih dahulu.', 'A /0 allowlist exempts that entire IP family. Review panel access first.')));

  const grid = el('div', '');
  grid.className = 'linuxInputs';
  function select(label, options, value) {
    const field = el('label', label), input = document.createElement('select');
    for (const [id,name] of options) input.add(new Option(name,id));
    if (value) input.value = value;
    field.append(input);
    grid.append(field);
    return input;
  }
  const zone = select(tr('Zona','Zone'), zones.groups.map(g => [g.name,g.name]), saved?.zone);
  const direction = select(tr('Arah','Direction'), [['in',tr('Masuk','Inbound')],['out',tr('Keluar','Outbound')]],saved?.direction);
  const label = el('label', tr('Kode negara','Country codes'));
  const codes = document.createElement('input');
  codes.placeholder = 'ID, US, JP';
  codes.value = saved?.countries || '';
  codes.maxLength = 128;
  label.append(codes);
  grid.append(label);
  const selected = () => [...new Set(codes.value.toUpperCase().split(',').map(x => x.trim()).filter(Boolean))];
  if (typeof Intl.DisplayNames === 'function') {
    const names = new Intl.DisplayNames([language], {type:'region',fallback:'none'});
    const choices = [];
    for (const a of 'ABCDEFGHIJKLMNOPQRSTUVWXYZ') for (const b of 'ABCDEFGHIJKLMNOPQRSTUVWXYZ') {
      const id = a+b, name = names.of(id);
      if (name && id !== 'ZZ') choices.push([id, name + ' (' + id + ')']);
    }
    choices.sort((a,b) => a[1].localeCompare(b[1],language));
    const add = select(tr('Tambah negara','Add country'), [['',tr('Pilih','Choose')],...choices]);
    add.onchange = () => {
      if (add.value) codes.value = [...new Set([...selected(),add.value])].join(', ');
      add.value = '';
    };
  }
  const bar = el('div', ''), progress = el('small','');
  bar.className = 'actions';
  progress.setAttribute('role', 'status');
  const review = async g => {
    if (revision !== state.revision) throw Error(tr('Muat ulang','Reload'));
    const next = structuredClone(zones);
    if (g) next.geoip = g;
    else delete next.geoip;
    await reviewChange('zones/preview','zones/apply',{zones:next},tr('Terapkan GeoIP','Apply GeoIP'));
  };
  const prepare = action(tr('Tinjau blokir atau pembaruan','Review block or update'), async () => {
    const countries = selected().sort().join(',');
    if (!/^[A-Z]{2}(,[A-Z]{2}){0,31}$/.test(countries)) throw Error(tr('Pilih 1–32 negara.', 'Select 1–32 countries.'));
    prepare.disabled = true;
    progress.textContent = tr('Memeriksa DB-IP…','Checking DB-IP…');
    try {
      const data = saved?.countries === countries && saved.month === new Date().toISOString().slice(0,7)
        ? saved : await api('geo/prepare',{countries});
      progress.textContent = '';
      const next = {...data, direction:direction.value, zone:zone.value};
      if (saved && saved.digest === next.digest && saved.direction === next.direction && saved.zone === next.zone)
        throw Error(tr('Data dan kebijakan sudah terbaru.', 'Data and policy are current.'));
      await review(next);
    } finally {
      prepare.disabled = false;
      progress.textContent = '';
    }
  });
  prepare.className = 'primary';
  bar.append(prepare);
  if (saved) bar.append(action(tr('Tinjau penonaktifan','Review turning off'), () => review(null),true));
  box.append(el('h4', tr('Pilih 1–32 negara', 'Select 1–32 countries')), grid, el('small', tr('Tinjau pembaruan setiap bulan. Jika unduhan gagal, data aktif tetap digunakan.',
    'Review updates monthly. Failed downloads leave the active data in place.')), bar, progress);
}
