'use strict';

async function drawHA() {
  const box = $('haPanel'), zones = structuredClone(state.zones), revision = state.revision;
  const saved = zones?.ha, draft = {...saved};
  const status = el('div',''), actions = el('div','');
  actions.className = 'actions';
  status.className = 'moduleStatus';
  box.replaceChildren(el('h3', 'Keepalived · conntrackd'), status);
  async function review(ha) {
    if (revision !== state.revision) throw Error(tr('Muat ulang','Reload'));
    const next = structuredClone(zones);
    if (ha) next.ha = ha;
    else delete next.ha;
    await reviewChange('zones/preview','zones/apply',{zones:next},tr('Terapkan HA','Apply HA'));
  }
  async function refresh() {
    const s = await api('ha');
    if (revision !== state.revision) return;
    const role = !s.Running ? (saved ? tr('Terhenti','Stopped') : tr('Nonaktif','Off')) :
      s.Maintenance ? tr('Pemeliharaan','Maintenance') : s.Active ? tr('Aktif','Active') : tr('Cadangan','Standby');
    const bar = el('div','');
    bar.className = 'ruleTitle';
    const badge = el('span', role);
    badge.className = 'badge ' + (s.Running && !s.Maintenance ? 'active' : 'off');
    bar.append(badge,action(tr('Segarkan status','Refresh status'),refresh));
    status.replaceChildren(bar);
    if (s.Error) {
      const warning = el('p',s.Error);
      warning.className = 'status';
      status.append(warning);
    }
    if (!saved) return;
    const yes = tr('Ya','Yes'), no = tr('Tidak','No');
    const metrics = el('dl', '');
    metrics.className = 'haMetrics';
    for (const [title,value] of [
      [tr('Saksi tersambung','Witness online'),s.WitnessOnline],
      [tr('Pemegang izin','Lease holder'),s.Owner || '—'],
      [tr('Peer tersambung','Peer online'),s.PeerSeen],
      [tr('Kebijakan sama','Matching policy'),s.SamePolicy],
      [tr('Peer siap','Peer ready'),s.PeerReady],
      ['VRRP master',s.Master]
    ]) {
      const cell = el('div', '');
      cell.append(el('dt', title), el('dd', typeof value === 'string' ? value : value ? yes : no));
      metrics.append(cell);
    }
    status.append(metrics);
    actions.replaceChildren();
    if (state.pending) return;
    actions.append(action(saved.maintenance ? tr('Keluar dari pemeliharaan','Leave maintenance') :
      tr('Masuk pemeliharaan','Enter maintenance'),()=>review({...saved,maintenance:!saved.maintenance})));
    if (!s.Active && s.Owner===saved.peer && s.WitnessOnline)
      actions.append(action(tr('Tinjau sinkronisasi','Review policy sync'),()=>
        reviewChange('ha/sync/preview','ha/sync',{},tr('Salin kebijakan peer','Copy peer policy'))));
    actions.append(action(tr('Tinjau penonaktifan','Review turning off'),()=>review(null),true));
  }
  if (!zones?.enabled || state.pending) {
    box.append(el('p',tr('Aktifkan zona dan konfirmasi perubahan dahulu.','Enable zones and confirm pending changes first.')));
    return refresh();
  }
  box.append(el('p',tr('Siapkan Keepalived, conntrackd, WireGuard khusus dan satu saksi independen. Jika saksi gagal, IP virtual dilepas.',
    'Set up Keepalived, conntrackd, dedicated WireGuard and one independent witness. Losing the witness withdraws the virtual IP.')));
  const row = el('div','');
  row.className = 'zoneRow';
  for (const [key,title,hint] of [
    ['device',tr('Interface IP virtual','Virtual IP interface'),''],
    ['vip',tr('IPv4 virtual','Virtual IPv4'),'192.0.2.254'],
    ['link',tr('Interface WireGuard','WireGuard interface'),'sync0'],
    ['local',tr('IP tunnel lokal','Local tunnel IP'),'10.40.0.1'],
    ['peer',tr('IP tunnel peer','Peer tunnel IP'),'10.40.0.2'],
    ['witness',tr('IP tunnel saksi','Witness tunnel IP'),'10.40.0.3'],
    ['vrid','VRID','44']
  ]) {
    const label = el('label',title), input = document.createElement(key==='device'?'select':'input');
    if (key==='device') {
      for (const name of zones.groups.flatMap(g=>g.interfaces)) input.add(new Option(name,name));
      draft.device ||= input.value;
    }
    if (key==='vrid') { input.type='number'; input.min=1; input.max=255; }
    input.disabled = !!saved;
    input.placeholder = hint;
    input.value = draft[key] || '';
    input.oninput = ()=>{ draft[key]=key==='vrid'?Number(input.value):input.value.trim(); };
    label.append(input);
    row.append(label);
  }
  if (!saved) {
    const button = action(tr('Tinjau perubahan','Review changes'),()=>review(draft));
    button.className = 'primary';
    actions.append(button);
  }
  box.append(row,el('p',tr('Sinkronisasi mengganti rule, NAT, alias dan kebijakan zona pada cadangan. Akses admin dan layanan tetap lokal. Uji akses dan konfirmasi dalam 120 detik.',
    'Sync replaces standby rules, NAT, aliases and zone policies. Management access and services stay local. Test access and confirm within 120 seconds.')),actions);
  await refresh();
}
