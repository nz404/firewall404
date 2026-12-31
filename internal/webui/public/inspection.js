'use strict';

async function drawInspection() {
  const box = $('inspectionPanel'), zones = structuredClone(state.zones), revision = state.revision;
  const saved = zones?.inspection, config = structuredClone(saved || {});
  const heading = el('div',''), badge = el('span','');
  heading.className = 'ruleTitle';
  heading.append(el('h3','Suricata · IDS / IPS'),badge);
  const status = el('div',''), form = el('div',''), alerts = el('div',''), exceptions = el('div','');
  const tools = el('div',''), search = document.createElement('input');
  tools.className = 'actions';
  status.className = 'moduleStatus';
  form.className = 'sensorForm';
  alerts.className = 'alertList';
  search.type = 'search';
  search.placeholder = tr('Filter IP, SID, aksi, atau pesan','Filter IP, SID, action or message');
  search.setAttribute('aria-label',search.placeholder);
  const update = action(tr('Perbarui ET Open','Update ET Open'), async () => refresh(await api('inspection/update',{})));
  tools.append(action(tr('Segarkan status','Refresh status'),async () => refresh(await api('inspection'))),update);
  box.replaceChildren(heading,status,tools,form,exceptions,el('h4',tr('Alert terbaru','Recent alerts')),search,alerts);
  let report;
  const editable = zones?.enabled && !state.pending;
  function changeSID(key,id) {
    for (const name of ['disabled','suppressed']) config[name] = (config[name] || []).filter(s => s !== id);
    if (key) config[key].push(id);
    renderList();
  }
  function renderList() {
    exceptions.replaceChildren();
    for (const key of ['disabled','suppressed']) {
      for (const id of config[key] || []) {
        const row = el('div','');
        row.className = 'actions';
        row.append(el('span',(key === 'disabled' ? tr('Nonaktif','Disabled') : tr('Disenyapkan','Suppressed'))+' · SID '+id));
        if (editable) row.append(action(tr('Pulihkan','Restore'),()=>changeSID('',id)));
        exceptions.append(row);
      }
    }
    alerts.replaceChildren();
    const term = search.value.trim().toLowerCase();
    for (const event of [...(report.Events || [])].reverse()) {
      if (!Object.values(event).join(' ').toLowerCase().includes(term)) continue;
      const row = el('div',''), buttons = el('div','');
      row.className = 'zoneRow';
      buttons.className = 'actions';
      row.append(el('small',event.Time+' · '+event.Interface+' · '+event.Action),
        el('strong','SID '+event.SID+' · '+event.Message),el('span',event.Source+' → '+event.Destination));
      if (editable) buttons.append(
        action(tr('Senyapkan alert','Suppress alert'),()=>changeSID('suppressed',event.SID)),
        action(tr('Nonaktifkan rule','Disable rule'),()=>changeSID('disabled',event.SID),true));
      // Avoid moving the list between mouse down and click when the
      // search field loses focus on a small viewport.
      buttons.onmousedown = e => { if (document.activeElement === search) e.preventDefault(); };
      row.append(buttons);
      alerts.append(row);
    }
    if (!alerts.childElementCount) alerts.append(el('p',tr('Belum ada alert yang cocok.','No matching alerts.')));
  }
  search.oninput = renderList;
  function refresh(result) {
    panelNav.availability('services/inspection', Boolean(result.Version));
    if (revision !== state.revision) return;
    report = result;
    badge.textContent = result.Running ? tr('Aktif','Running') : saved ? tr('Periksa status','Check status') : tr('Nonaktif','Off');
    badge.className = 'badge '+(result.Running ? 'active' : 'off');
    status.replaceChildren(el('strong',result.Version || tr('Pasang Suricata 8 dengan sudo firewall404-activate --modules (2).','Run sudo firewall404-activate --modules and select 2 for Suricata 8.')),
      el('p',result.CPUs+' CPU · '+result.AvailableMB+' MiB '+tr('tersedia','available')+' · ET Open · '+result.Rules+' '+tr('rule','rules')+
      (result.Updated ? ' · '+new Date(result.Updated).toLocaleString() : '')));
    if (result.Low) status.append(el('strong',tr('Sumber daya rendah. Disarankan 2 CPU dan 2 GiB RAM bebas atau lebih.','Low resources. Allow at least 2 CPUs and 2 GiB free RAM.')));
    if (result.Updating) status.append(el('p',tr('Memvalidasi ET Open. Segarkan untuk melihat hasil.','Validating ET Open. Refresh for results.')));
    for (const msg of [result.Error,result.UpdateError]) if (msg) {
      const warning = el('p', msg);
      warning.className = 'status';
      status.append(warning);
    }
    update.disabled = !result.Version || !!result.Updating || !!state.pending;
    renderList();
  }
  if (editable) {
    form.append(el('p',tr(
      'IDS hanya mendeteksi. IPS memeriksa trafik yang diteruskan dua arah dan memblokir kecocokan ET berkeyakinan tinggi. Akses ke gateway tidak masuk antrean.',
      'IDS detects only. IPS inspects forwarded traffic in both directions and drops high-confidence ET matches. Gateway access stays outside the queue.')));
    const choices = new Map(), failure = document.createElement('select');
    const links = el('div','');
    links.className = 'zoneRow';
    for (const group of zones.groups) for (const device of group.interfaces) {
      const label = el('label',group.name+' · '+device), mode = document.createElement('select');
      for (const [value,title] of [['off',tr('Nonaktif','Off')],['ids','IDS'],['ips','IPS']]) mode.add(new Option(title,value));
      mode.value = saved?.sensors.find(s=>s.device===device)?.mode || 'off';
      choices.set(device,mode);
      label.append(mode);
      links.append(label);
    }
    const policy = el('label',tr('Jika IPS berhenti','If IPS stops'));
    failure.add(new Option(tr('Pilih kebijakan','Choose a policy'),''));
    failure.add(new Option(tr('Fail-open · trafik lewat tanpa inspeksi','Fail-open · pass traffic without inspection'),'open'));
    failure.add(new Option(tr('Fail-closed · blokir trafik, risiko putus koneksi','Fail-closed · block traffic, risk of outage'),'closed'));
    failure.value = saved?.failure || '';
    policy.append(failure);
    function toggle() { policy.hidden = ![...choices.values()].some(m=>m.value==='ips'); }
    for (const mode of choices.values()) mode.onchange = toggle;
    toggle();
    const review = action(tr('Tinjau perubahan','Review changes'),async () => {
      if (revision !== state.revision) throw Error(tr('Muat ulang','Reload'));
      const next = structuredClone(zones);
      config.sensors = [...choices].filter(([,m])=>m.value!=='off').map(([device,m])=>({device,mode:m.value}));
      delete config.failure;
      if (config.sensors.some(s=>s.mode==='ips')) {
        if (!failure.value) throw Error(tr('Pilih kebijakan IPS','Choose an IPS failure policy'));
        config.failure = failure.value;
      }
      if (config.sensors.length) next.inspection = config;
      else delete next.inspection;
      await reviewChange('zones/preview','zones/apply',{zones:next},tr('Terapkan inspeksi','Apply inspection'));
    });
    review.className = 'primary';
    form.append(links,policy,el('p',tr(
      'Senyapkan menyembunyikan alert. Nonaktifkan menghentikan deteksi dan blokir SID tersebut di semua sensor. Tinjau dan konfirmasi perubahan dalam 120 detik.',
      'Suppress hides alerts. Disable stops detection and blocking for that SID on all sensors. Review and confirm changes within 120 seconds.')),review);
  } else form.append(el('p',tr('Aktifkan zona dan selesaikan konfirmasi dahulu.','Enable zones and finish pending changes first.')));
  refresh(await api('inspection'));
}
