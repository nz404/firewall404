'use strict';

async function drawMultiWAN() {
  const box = $('wanPanel'), zones = structuredClone(state.zones), revision = state.revision;
  const saved = zones?.multiwan;
  const devices = zones?.groups?.find(g => g.name === 'WAN')?.interfaces || [];
  const header = el('div', '');
  header.className = 'ruleTitle';
  const badge = el('span', saved ? tr('Aktif','Enabled') : tr('Nonaktif','Off'));
  badge.className = 'badge ' + (saved ? 'active' : 'off');
  header.append(el('h3', 'Multi-WAN · Failover'), badge);
  const status = el('div','');
  box.replaceChildren(header, status);
  async function refresh() {
    const result = await api('multiwan');
    if (revision !== state.revision) return;
    const bar = el('div','');
    bar.className = 'bar';
    bar.append(el('h4', tr('Kesehatan WAN','WAN health')), action(tr('Segarkan','Refresh'), refresh));
    status.replaceChildren(bar);
    if (result.Error) status.append(el('strong',result.Error));
    for (const link of result.Links || []) {
      const row = el('div',''), tag = el('span',link.Active ? tr('Utama saat ini','Selected') : tr('Cadangan','Standby'));
      tag.className = 'badge ' + (link.Active && !link.Down ? 'active' : 'off');
      row.className = 'actions';
      const health = !link.Checked ? tr('Menunggu','Waiting') : link.Down ? tr('Gagal','Down') :
        link.Reachable ? tr('Terhubung','Reachable') : tr('Memeriksa','Checking');
      row.append(el('strong',link.Device + ' · IPv' + link.Family),tag,
        el('span',health + ' · ' + link.Reachable + '/' + link.Total + ' · ' + tr('Prioritas','Priority') + ' ' + link.Priority),
        el('small',link.Checked ? new Date(link.Checked).toLocaleString() : ''));
      status.append(row);
    }
    const history = el('details','');
    history.append(el('summary',tr('Riwayat perpindahan','Switch history') + ' (' + (result.History?.length || 0) + ')'));
    for (const h of result.History || []) {
      history.append(el('p',new Date(h.Time).toLocaleString() + ' · IPv' + h.Family + ' · ' + h.From + ' → ' + h.To + ' · ' + h.Reason));
    }
    status.append(history);
  }
  if (!zones?.enabled || devices.length < 2 || state.pending) {
    box.append(el('p',tr('Masukkan minimal dua interface ke zona WAN aktif dan konfirmasi perubahan dahulu.',
      'Assign at least two interfaces to the active WAN zone and confirm pending changes first.')));
    return refresh();
  }
  const draft = structuredClone(saved || {interval:5, down:3, up:4, delay:10, nat:false, links:[]});
  const addLink = (device) => {
    const src = inventory.Addresses?.find(a => a.Step.name === device && !a.Step.cidr.includes(':'));
    const route = inventory.Routes?.find(r => r.Step.name === device && r.Step.cidr === '0.0.0.0/0' && r.Table === 254);
    draft.links.push({device, priority:10*(draft.links.length+1), source:src?.Step.cidr.split('/')[0] || '', gateway:route?.Step.gateway || '', targets:''});
  };
  if (!saved) devices.slice(0,2).forEach(addLink);
  const list = el('div',''), settings = el('div',''), bar = el('div','');
  settings.className = 'zoneRow';
  bar.className = 'actions';
  function input(parent,row,key,title,placeholder,range) {
    const field = el('label',title), control = document.createElement('input');
    if (range) { control.type='number'; control.min=range[0]; control.max=range[1]; }
    control.value = row[key];
    control.placeholder = placeholder;
    control.oninput = () => {
      row[key] = range ? Number(control.value) : key === 'targets' ? control.value.split(',').map(x => x.trim()).join(',') : control.value.trim();
    };
    field.append(control);
    parent.append(field);
  }
  function render() {
    list.replaceChildren();
    for (const l of draft.links) {
      const row = el('div',''), label = el('label','WAN'), select = document.createElement('select');
      row.className = 'zoneRow';
      for (const device of devices) select.add(new Option(device,device));
      select.value = l.device;
      select.onchange = () => { l.device=select.value; l.source=''; l.gateway=''; render(); };
      label.append(select);
      row.append(label);
      input(row,l,'priority',tr('Prioritas','Priority'),'10',[1,999]);
      input(row,l,'source',tr('IP lokal','Local IP'),'192.0.2.10');
      input(row,l,'gateway','Gateway','192.0.2.1');
      input(row,l,'targets',tr('Target TCP 443','TCP 443 targets'),'IP, IP, …');
      row.append(action(tr('Hapus','Delete'),() => { draft.links.splice(draft.links.indexOf(l),1); render(); },true));
      list.append(row);
    }
  }
  render();
  input(settings,draft,'interval',tr('Interval (detik)','Interval (seconds)'),'5',[3,300]);
  input(settings,draft,'down',tr('Putaran gagal','Failed rounds'),'3',[2,20]);
  input(settings,draft,'up',tr('Putaran pulih','Recovery rounds'),'4',[2,20]);
  input(settings,draft,'delay',tr('Jeda minimum (detik)','Minimum delay (seconds)'),'10',[1,900]);
  const nat = el('label',''), check = document.createElement('input');
  check.type = 'checkbox';
  check.checked = draft.nat;
  check.onchange = () => { draft.nat=check.checked; };
  nat.append(check,tr('Masquerade IPv4 dari zona internal melalui WAN terpilih','Masquerade IPv4 from internal zones through the selected WAN'));
  async function review(enabled) {
    if (revision !== state.revision) throw Error(tr('Muat ulang','Reload'));
    const next = structuredClone(zones);
    if (enabled) next.multiwan = draft;
    else delete next.multiwan;
    await reviewChange('zones/preview','zones/apply',{zones:next},tr('Terapkan Multi-WAN','Apply Multi-WAN'));
  }
  const apply = action(tr('Tinjau perubahan','Review changes'), () => review(true));
  apply.className = 'primary';
  bar.append(action(tr('Tambah WAN','Add WAN'),() => {
    if (draft.links.length >= 8) throw Error(tr('Maksimal 8 entri','Maximum 8 entries'));
    addLink(devices.find(d => !draft.links.some(l => l.device === d)) || devices[0]);
    render();
  }),apply);
  if (saved) bar.append(action(tr('Tinjau penonaktifan','Review turning off'),() => review(false),true));
  box.append(el('p',tr('Angka prioritas terkecil didahulukan. Gunakan minimal dua WAN per keluarga IP dan 2–5 IP target per WAN. Satu respons TCP 443 cukup. Perpindahan memerlukan jumlah putaran dan jeda minimum.',
    'Lowest priority number wins. Use at least two WANs per IP family and 2–5 target IPs per WAN. One TCP 443 response is sufficient. Switching requires both the round threshold and minimum delay.')),
    list,settings,nat,el('small',tr('Gunakan IP lokal tetap. Periksa forwarding, aturan NAT dan akses SSH. Koneksi yang sedang berjalan bisa terputus.','Use stable local addresses. Check forwarding, NAT rules and SSH access. Existing connections may break.')),bar);
  await refresh();
}
