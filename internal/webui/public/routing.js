'use strict';

async function drawRouting() {
  const box = $('routingPanel'), zones = structuredClone(state.zones), revision = state.revision;
  const saved = zones?.routing;
  const draft = {routerID:'', asn:0, ...structuredClone(saved)};
  draft.peers ||= [];
  draft.areas ||= [];
  const heading = el('div',''), badge = el('span',''), status = el('div',''), learned = el('div','');
  heading.className = 'ruleTitle';
  status.className = 'moduleStatus';
  learned.className = 'routeReport';
  heading.append(el('h3',tr('Routing dinamis · IPv4','Dynamic routing · IPv4')),badge);
  box.replaceChildren(heading,status);
  async function refresh() {
    const result = await api('routing');
    panelNav.availability('services/routing', Boolean(result.Version));
    if (revision !== state.revision) return;
    badge.className = 'badge '+(result.Running?'active':'off');
    badge.textContent = result.Running ? tr('Aktif','Running') : saved ? tr('Periksa status','Check status') : tr('Nonaktif','Off');
    const bar = el('div','');
    bar.className = 'bar';
    bar.append(el('strong',result.Version || tr('Pasang FRR 10 dengan sudo firewall404-activate --modules (1).','Run sudo firewall404-activate --modules and select 1 for FRR 10.')),
      action(tr('Segarkan status','Refresh status'),refresh));
    status.replaceChildren(bar);
    if (result.Error) {
      const warning = el('p', result.Error);
      warning.className = 'status';
      status.append(warning);
    }
    learned.replaceChildren();
    for (const [key,title] of [['BGP','BGP'],['OSPF',tr('Tetangga OSPF','OSPF neighbors')],['Routes',tr('Rute yang dipelajari','Learned routes')]]) {
      if (result[key]?.trim()) {
        const output = el('pre', result[key].trim());
        output.tabIndex = 0;
        output.setAttribute('aria-label', title);
        learned.append(el('h4',title), output);
      }
    }
  }
  if (!zones?.enabled || state.pending) {
    box.append(el('p',tr('Aktifkan zona dan konfirmasi perubahan dahulu.','Enable zones and confirm pending changes first.')),learned);
    return refresh();
  }
  const devices = zones.groups.flatMap(g=>g.interfaces);
  function field(row,item,key,title,hint) {
    const label = el('label',title), control = document.createElement('input');
    if (key==='asn' || key==='remoteAS') {
      control.type='number'; control.min=1; control.max=4294967294;
    }
    control.value=item[key] || '';
    control.placeholder=hint;
    control.oninput=()=>{
      item[key]=control.type==='number'?Number(control.value):control.value.split(',').map(s=>s.trim()).join(',');
    };
    label.append(control);
    row.append(label);
  }
  const settings=el('div',''), peers=el('div',''), areas=el('div','');
  settings.className='zoneRow';
  field(settings,draft,'routerID','Router ID','192.0.2.1');
  field(settings,draft,'asn',tr('AS lokal BGP','BGP local AS'),'65001');
  function group(target,items,isBGP) {
    target.replaceChildren();
    for (const item of items) {
      const row=el('div',''), label=el('label','Interface'), select=document.createElement('select');
      row.className='zoneRow';
      for (const device of devices) select.add(new Option(device,device));
      select.value=item.device;
      select.onchange=()=>{item.device=select.value;};
      label.append(select);
      row.append(label);
      if (isBGP) {
        field(row,item,'address',tr('Tetangga BGP','BGP neighbor'),'192.0.2.2');
        field(row,item,'remoteAS',tr('AS tetangga','Remote AS'),'65002');
        field(row,item,'import',tr('Impor wajib','Required imports'),'198.51.100.0/24');
        field(row,item,'export',tr('Ekspor opsional','Optional exports'),tr('Tolak semua','Deny all'));
      } else {
        field(row,item,'network',tr('Jaringan lokal','Connected network'),'192.0.2.0/24');
        field(row,item,'area','Area','0.0.0.0');
        field(row,item,'neighbor',tr('Tetangga NBMA','NBMA neighbor'),tr('Otomatis','Automatic'));
        const check=document.createElement('input'), passive=el('label','');
        check.type='checkbox';
        check.checked=!!item.passive;
        check.onchange=()=>{item.passive=check.checked;};
        passive.append(check,tr('Pasif','Passive'));
        row.append(passive);
      }
      row.append(action(tr('Hapus','Remove'),()=>{items.splice(items.indexOf(item),1);group(target,items,isBGP);},true));
      target.append(row);
    }
  }
  function header(target,items,bgp) {
    const bar=el('div','');
    bar.className='bar';
    bar.append(el('h4',bgp?'BGP':'OSPFv2'),action(bgp?tr('Tambah tetangga','Add neighbor'):tr('Tambah jaringan','Add network'),()=>{
      items.push(bgp?{device:devices[0],address:'',remoteAS:0,import:'',export:''}:{device:devices[0],network:'',area:'0.0.0.0',passive:true});
      group(target,items,bgp);
    }));
    group(target,items,bgp);
    return bar;
  }
  async function review(on) {
    if (revision!==state.revision) throw Error(tr('Muat ulang','Reload'));
    const next=structuredClone(zones);
    if (on) {
      next.routing=structuredClone(draft);
      if (!draft.peers.length) delete next.routing.asn;
    } else delete next.routing;
    await reviewChange('zones/preview','zones/apply',{zones:next},tr('Terapkan routing','Apply routing'));
  }
  const bar=el('div',''), submit=action(tr('Tinjau perubahan','Review changes'),()=>review(true));
  submit.className='primary';
  bar.className='actions';
  bar.append(submit);
  if (saved) bar.append(action(tr('Tinjau penonaktifan','Review turning off'),()=>review(false),true));
  box.append(settings,header(peers,draft.peers,true),el('small',tr(
    'Gunakan prefiks IPv4 persis, pisahkan dengan koma. Impor wajib. Ekspor kosong menolak semua. Hanya jaringan lokal terhubung yang dapat diekspor.',
    'Use exact IPv4 prefixes separated by commas. Imports are required. Empty exports deny all. Only connected networks can be exported.')),peers,
    header(areas,draft.areas,false),el('small',tr(
      'OSPF mengumumkan jaringan yang dipilih. Pasif tidak membentuk hubungan tetangga. Kosongkan NBMA untuk penemuan otomatis pada jaringan aktif.',
      'OSPF advertises selected networks. Passive interfaces form no adjacencies. Leave NBMA empty for automatic discovery on active networks.')),areas,
    el('small',tr('Hanya trafik yang diteruskan. Periksa akses admin dan konfirmasi dalam 120 detik.',
      'Forwarded traffic only. Check management access and confirm within 120 seconds.')),bar,learned);
  await refresh();
}
