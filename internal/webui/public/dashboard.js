'use strict';

(() => {
  const view = $('dashboard'), select = $('dashLink'), chart = $('dashChart');
  let generation = 0, metricsTimer, flowsTimer, samples = [], table;
  const missing = '—';
  const locale = () => language === 'id' ? 'id-ID' : 'en-GB';
  const unavailable = () => tr('Tidak tersedia', 'Unavailable');

  function units(value, scale, labels) {
    if (!Number.isFinite(value)) return missing;
    let i = 0;
    while (value >= scale && i < labels.length - 1) {
      i++;
      value /= scale;
    }
    return value.toLocaleString(locale(), { maximumFractionDigits: 1 }) + ' ' + labels[i];
  }
  const bytes = value => units(value, 1024, ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB']);
  const rate = value => units(value, 1000, ['b/s', 'kb/s', 'Mb/s', 'Gb/s', 'Tb/s']);

  function meter(id, percent, usage) {
    const bar = $(id + 'Bar');
    bar.hidden = !Number.isFinite(percent);
    bar.value = bar.hidden ? 0 : percent;
    $(id + 'Value').textContent = bar.hidden ? missing : percent.toLocaleString(locale(), { minimumFractionDigits: 1, maximumFractionDigits: 1 }) + '%';
    if (id !== 'cpu') $(id + 'Size').textContent = usage ? bytes(usage.used) + ' / ' + bytes(usage.total) : unavailable();
  }

  function renderVitals(sample) {
    meter('cpu', sample?.cpu);
    for (const [id, value] of [['ram', sample?.memory], ['disk', sample?.disk]]) {
      meter(id, value?.total ? 100 * value.used / value.total : null, value);
    }
    const s = sample?.uptime;
    const days = Math.floor(s / 86400);
    const clock = n => String(Math.floor(n) % 60).padStart(2, '0');
    $('uptimeValue').textContent = Number.isFinite(s)
      ? (days ? days + tr(' hari ', 'd ') : '') + Math.floor(s / 3600) % 24 + ':' + clock(s / 60) + ':' + clock(s)
      : missing;
    $('uptimeSince').textContent = Number.isFinite(s)
      ? tr('Sejak ', 'Since ') + new Date(sample.time - s * 1000).toLocaleDateString(locale()) : '';
    const services = $('dashServices');
    services.replaceChildren();
    // A successful response requires an authenticated database read and a
    // successful daemon status RPC. Never show cached green checks on failure.
    for (const [name, ready, description] of [
      [tr('Panel web', 'Web panel'), !!sample, tr('Akses dasbor', 'Dashboard access')],
      ['firewall404d', !!sample, tr('Kontrol firewall', 'Firewall control')],
      ['SQLite', !!sample, tr('Basis data panel', 'Panel database')],
      ['NFLOG', sample?.liveLog, tr('Pencatatan paket', 'Packet logging')],
    ]) {
      const row = el('div', '');
      const title = el('div', '');
      title.append(el('strong', name));
      if (view.classList.contains('focused')) title.append(el('small', description));
      row.append(title);
      const flag = el('span', ready ? tr('Aktif', 'Online') : sample ? unavailable() : tr('Tidak diketahui', 'Unknown'));
      flag.className = 'badge ' + (ready ? 'active' : 'off');
      row.append(flag);
      services.append(row);
    }
  }

  function svg(tag, attrs, label) {
    const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
    for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
    if (label) node.textContent = label;
    chart.append(node);
  }

  function drawChart() {
    const latest = samples.at(-1);
    const link = latest?.devices.get(select.value);
    $('rxRate').textContent = rate(link?.in);
    $('txRate').textContent = rate(link?.out);
    $('dashNote').textContent = !link ? unavailable() : link.in == null
      ? tr('Menunggu sampel berikutnya', 'Waiting for next sample')
      : 'RX ' + bytes(link.rx) + '  ·  TX ' + bytes(link.tx) +
        (latest.limited ? tr(' · Daftar interface dibatasi', ' · Interface list limited') : '');
    chart.replaceChildren();
    if (!link || !chart.clientWidth) return;
    const w = chart.clientWidth, left = 82, right = w - 6, floor = 155;
    // Grow the time axis in ten-second steps as the first minute fills.
    const seconds = Math.max(10, Math.ceil((latest.time - samples[0].time) / 10000) * 10);
    const points = samples.map(s => ({
      x: right - (latest.time - s.time) / (seconds * 1000) * (right - left),
      link: s.devices.get(select.value),
    }));
    const peak = Math.max(1, ...points.flatMap(p => [p.link?.in || 0, p.link?.out || 0]));
    const step = 10 ** Math.floor(Math.log10(peak));
    const top = Math.ceil(peak / step) * step;
    const y = v => floor - v / top * 140;
    chart.setAttribute('viewBox', '0 0 ' + w + ' 184');
    for (const part of [0, 0.25, 0.5, 0.75, 1]) {
      const level = y(top * part);
      svg('line', { x1: left, x2: right, y1: level, y2: level });
      svg('text', { x: 0, y: level + 4 }, rate(top * part));
    }
    svg('text', { x: left, y: 178 }, '−' + seconds + ' s');
    if (w >= 340) svg('text', { x: (left + right) / 2, y: 178, 'text-anchor': 'middle' }, '−' + seconds / 2 + ' s');
    svg('text', { x: right, y: 178, 'text-anchor': 'end' }, tr('Kini', 'Now'));
    for (const dir of ['in', 'out']) {
      let path = '', area = '', start, end;
      function finishSegment() {
        if (start !== undefined) area += 'L' + end + ' ' + floor + 'H' + start + 'Z';
        start = undefined;
      }
      for (const p of points) {
        const v = p.link?.[dir];
        if (!Number.isFinite(v)) { finishSegment(); continue; }
        const point = (start === undefined ? 'M' : 'L') + p.x + ' ' + y(v);
        start ??= p.x;
        end = p.x;
        path += point;
        area += point;
      }
      finishSegment();
      if (area) svg('path', { d: area, class: 'area-' + dir });
      if (path) svg('path', { d: path, class: dir });
      if (Number.isFinite(link[dir])) svg('circle', { cx: right, cy: y(link[dir]), r: 3, class: dir });
    }
  }

  const family = () => view.dataset.family;
  const matches = (value, f) => !!value && value.includes(':') === (f === 'ipv6');
  const ipHistory = [];
  let ipData, detailsTimer;
  const ipSelect = el('select','');
  ipSelect.id = 'ipSelect';
  ipSelect.setAttribute('aria-label','Interface');
  const ipHeading = el('div','');
  ipHeading.className = 'dashHead';
  ipHeading.append(el('h3','Interface'),ipSelect);
  const ipBody = el('div','');
  $('ipDetails').append(ipHeading,ipBody);
  ipSelect.onchange = () => { renderIP(); renderDetails(); };

  function captureIP(sample) {
    if (!sample?.Time || !sample.Links) { ipHistory.length=0; return; }
    const prev = ipHistory.at(-1);
    if (prev?.Time === sample.Time) return;
    if (prev && (prev.Time > sample.Time || sample.Time-prev.Time > 10000)) ipHistory.length=0;
    ipHistory.push(sample);
    while (sample.Time-ipHistory[0].Time>60000 || ipHistory.length>31) ipHistory.shift();
  }

  function renderIP() {
    const group = $('ipSummary');
    group.replaceChildren();
    if (group.hidden) return;
    const name = family() ? ipSelect.value : select.value;
    const latest = ipHistory.at(-1);
    for (const f of family() ? [family()] : ['ipv4','ipv6']) {
      const panel = el('section',''), heading = el('div','');
      panel.className='panel ipCard';
      panel.dataset.family=f;
      heading.className='dashHead';
      const title = 'IPv'+f.at(-1);
      heading.append(el('h3',title+' · '+(name || 'n/a')));
      if (!family() && admin()) {
        const more = el('a',tr('Status','Status')+' →');
        more.href='#/status/'+f;
        more.setAttribute('aria-label','Status '+title);
        heading.append(more);
      }
      panel.append(heading);
      if (!family()) {
        const active = ipData?.[0].Addresses?.filter(a=>a.Step.name===name && matches(a.Step.cidr,f)) || [];
        const addr = el('small',active.map(a=>a.Step.cidr).join(' · ') || 'n/a');
        addr.className='ipAddresses';
        panel.append(addr);
      }
      const points = ipHistory.map((s,i) => {
        const row = s.Links[name]?.[f], prev = ipHistory[i-1], old = prev?.Links[name]?.[f];
        const point = {time:s.Time};
        for (const dir of ['rx','tx']) {
          const b = row?.[dir]?.bytes, a = old?.[dir]?.bytes;
          if (Number.isFinite(a) && Number.isFinite(b) && b>=a && row[dir].packets>=old[dir].packets)
            point[dir] = (b-a)*8000/(s.Time-prev.Time);
        }
        return point;
      });
      for (const dir of ['rx','tx']) {
        const stats = latest?.Links[name]?.[f]?.[dir], speed = points.at(-1)?.[dir];
        const row = el('div','');
        row.className='ipNumbers '+dir;
        const count = (n,unit) => Number.isFinite(n) ? n.toLocaleString(locale())+' '+unit : 'n/a';
        row.append(el('strong',dir.toUpperCase()),el('b',Number.isFinite(speed)?rate(speed):'n/a'),
          el('span',count(stats?.bytes,'B')),el('span',count(stats?.packets,tr('paket','packets'))));
        panel.append(row);
      }
      const peak=Math.max(1,...points.flatMap(p=>[p.rx||0,p.tx||0]));
      const plot=document.createElementNS('http://www.w3.org/2000/svg','svg');
      plot.setAttribute('viewBox','0 0 480 72');
      plot.setAttribute('role','img');
      plot.setAttribute('aria-label',title+' RX / TX · 60 s');
      for (const dir of ['rx','tx']) {
        const path=document.createElementNS(plot.namespaceURI,'path');
        let d='', start=true;
        for (const point of points) {
          if (point[dir]===undefined) { start=true; continue; }
          d+=(start?'M':'L')+(480-(latest.Time-point.time)*.008)+' '+(69-66*point[dir]/peak);
          start=false;
        }
        path.setAttribute('class',dir);
        path.setAttribute('d',d);
        plot.append(path);
        const last=points.at(-1)?.[dir];
        if (last!==undefined) {
          const dot=document.createElementNS(plot.namespaceURI,'circle');
          dot.setAttribute('cx','477');
          dot.setAttribute('cy',69-66*last/peak);
          dot.setAttribute('r','3');
          dot.setAttribute('class',dir);
          plot.append(dot);
        }
      }
      panel.append(plot,el('small','60 s · '+tr('Puncak','Peak')+' '+(points.some(p=>p.rx!=null || p.tx!=null)
        ?rate(Math.max(...points.flatMap(p=>[p.rx||0,p.tx||0]))):'n/a')));
      group.append(panel);
    }
    const note = el('small','');
    const offloaded = table?.rows?.some(r=>r.offload && (!family() || family()===r.family));
    note.textContent = offloaded || latest?.Flowtables
      ? tr('Offload atau flowtable terdeteksi. Sebagian trafik mungkin tidak terhitung.',
        'Offload or flowtables detected. Counters may miss traffic.')
      : tr('Offload dapat melewati penghitung.','Offload may bypass counters.')+
        (latest?.Flowtables==null?' · Flowtable n/a':'');
    group.append(note);
  }

  function renderDetails() {
    const f = family(), dev = ipSelect.value;
    ipBody.replaceChildren();
    if (!f) return;
    if (!ipData) {ipBody.append(el('p','n/a')); return;}
    const [inv,report] = ipData;
    const link = inv.Links.find(l=>l.Name===dev);
    const d=report.Devices?.[dev];
    const ips=(inv.Addresses || []).filter(a=>a.Step.name===dev && matches(a.Step.cidr,f));
    const routes=(inv.Routes || []).filter(r=>matches(r.Step.cidr,f));
    const dns=d?.DNS?.filter(a=>matches(a,f));
    const gateways=[...new Set([...(d?.Gateway || []).filter(a=>matches(a,f)),
      ...routes.filter(r=>r.Step.name===dev && r.Step.cidr.endsWith('/0') && r.Table===254).map(r=>r.Step.gateway).filter(Boolean)])];
    const profile=report.Profiles?.find(p=>p.Profile.device===dev && p.Online && p.ID===d?.UUID);
    const settings=profile?.[f==='ipv4'?'V4':'V6'];
    const lease=d?.[f==='ipv4'?'Lease4':'Lease6'];
    const duration=d?.[f==='ipv4'?'Duration4':'Duration6'];
    const summary=el('div','');
    summary.className='zoneRow';
    const addr=ips.map(a=>a.Step.cidr);
    const stateText = !link ? 'n/a' : !link.Up || link.Status==='down' ? tr('Terputus','Down') :
      addr.length ? tr('Alamat aktif','Address assigned') : tr('Tanpa alamat','No address');
    for (const [key,val] of [['Status',stateText],['Gateway',gateways.join(', ')],['DNS',dns?.join(', ')],
      [tr('Konfigurasi','Configuration'),settings?.mode==='dhcp' ? (f==='ipv4'?'DHCP':'DHCPv6 + RA') : settings?.mode],
      [tr('Lease berakhir','Lease expiry'),lease ? new Date(lease*1000).toLocaleString(locale()) : null],
      [tr('Durasi lease','Lease duration'),duration ? duration+' s' : null],
      ...(f==='ipv6'?[[tr('Prefiks delegasi','Delegated prefix'),d?.DelegatedPrefix]]:[])]) {
      const cell=el('div','');
      cell.append(el('small',key),el('div',val || 'n/a'));
      summary.append(cell);
    }
    ipBody.append(summary);
    function listing(title,columns,rows) {
      ipBody.append(el('h3',title));
      if (!rows?.length) {ipBody.append(el('small',rows ? tr('Tidak ada entri','No entries'):'n/a'));return;}
      const grid=el('table',''),head=el('thead',''),body=el('tbody',''),labels=el('tr','');
      for (const col of columns) labels.append(el('th',col));
      head.append(labels);
      for (const values of rows) {
        const row=el('tr','');
        values.forEach((v,i)=>{const cell=el('td',v===0?'0':v || 'n/a'); cell.dataset.label=columns[i]; row.append(cell);});
        body.append(row);
      }
      grid.append(head,body);
      ipBody.append(grid);
    }
    listing(tr('Alamat','Addresses'),['IP / Prefix',tr('Sumber','Source'),tr('Waktu aktif alamat','Address uptime')],ips.map(a=>{
      const age=report.Ages?.[link?.Index+'/'+a.Step.cidr.split('/')[0]];
      return [a.Step.cidr,a.Origin,age==null ? null : age.toLocaleString(locale())+' s'];
    }));
    listing(tr('Tabel routing','Routing table'),[tr('Tujuan','Destination'),'Gateway',tr('Metrik','Metric'),tr('Tabel','Table'),tr('Sumber','Source')],
      routes.filter(r=>r.Step.name===dev).map(r=>[r.Step.cidr,r.Step.gateway,r.Step.metric,r.Table,r.Origin]));
    listing((f==='ipv4'?'ARP':'NDP')+(report.Limited?' · '+tr('Sebagian data','Partial sample'):''),
      ['IP','MAC','Status'],report.Neighbors?.filter(n=>n.Index===link?.Index && matches(n.Address,f)).map(n=>[n.Address,n.MAC,n.State]));
  }

  async function pollDetails(id) {
    const [inv,report] = await Promise.all([api('inventory').catch(()=>null),family()?api('ipstatus').catch(()=>null):null]);
    if (generation!==id || $('ipSummary').hidden) return;
    ipData=inv?[inv,report || {}]:null;
    const names=inv?.Links.map(l=>l.Name) || [];
    const prev=ipSelect.value;
    if (family() && (names.length!==ipSelect.length || names.some((s,i)=>ipSelect.options[i].value!==s))) {
      ipSelect.replaceChildren(...names.map(s=>new Option(s,s)));
      ipSelect.value=names.includes(prev)?prev:names.includes(select.value)?select.value:names.find(s=>s!=='lo')||names[0]||'';
    }
    renderDetails();
    renderIP();
    detailsTimer=setTimeout(()=>pollDetails(id),10000);
  }

  function renderMetrics(data) {
    captureIP(data.ip);
    renderVitals(data);
    const names = data.links.map(link => link.name);
    const previous = select.value;
    if (names.length !== select.length || names.some((name, i) => name !== select.options[i].value)) {
      select.replaceChildren(...names.map(name => new Option(name)));
      select.value = names.includes(previous) ? previous : names.find(name => name !== 'lo') || names[0] || '';
    }
    select.disabled = names.length === 0;
    const last = samples.at(-1)?.time;
    if (data.time < last || data.time - last > 15000) samples = [];
    if (data.time !== last) {
      samples.push({ time: data.time, limited: data.limited, devices: new Map(data.links.map(l => [l.name, l])) });
      samples = samples.filter(s => data.time - s.time <= 60000).slice(-31);
    }
    drawChart();
    renderIP();
    $('dashTime').textContent = tr('Diperbarui ', 'Updated ') + new Date(data.time).toLocaleTimeString(locale());
  }

  function renderFlows() {
    const rows = $('flowRows');
    rows.replaceChildren();
    if (!table?.available) {
      $('flowStatus').textContent = family() ? 'Conntrack · n/a' : table ? tr('Conntrack tidak tersedia', 'Conntrack unavailable') : '';
      return;
    }
    const filter = $('flowFilter').value.trim().toLowerCase();
    const fragment = document.createDocumentFragment();
    const labels = [...$('dashConnections').querySelectorAll('th')].map(th => th.textContent);
    const scoped = family() ? table.rows.filter(f=>f.family===family()) : table.rows;
    for (const f of scoped) {
      const empty = family() ? 'n/a' : missing;
      const cells = [f.proto, f.source, f.destination, f.state || empty, f.ttl == null ? empty : f.ttl + ' s'];
      if (!cells.join(' ').toLowerCase().includes(filter)) continue;
      const row = document.createElement('tr');
      for (const [i, value] of cells.entries()) {
        const cell = el('td', value);
        cell.dataset.label = labels[i];
        row.append(cell);
      }
      fragment.append(row);
    }
    rows.append(fragment);
    $('flowStatus').textContent = 'Conntrack · ' + rows.childElementCount + ' / ' + scoped.length +
      (table.limited ? tr(' · Sebagian data', ' · Partial sample') : '') +
      tr(' · Setiap 5 detik', ' · Every 5 seconds');
  }

  async function poll(id, flows) {
    try {
      const data = await api(flows ? 'conntrack' : 'dashboard');
      if (generation !== id) return;
      if (flows) { table = data; renderFlows(); renderIP(); }
      else renderMetrics(data);
    } catch (err) {
      if (generation !== id) return;
      if (flows) {
        table = null;
        renderFlows();
        $('flowStatus').textContent = err.message;
      } else {
        samples = [];
        ipHistory.length=0;
        renderIP();
        renderVitals(null);
        drawChart();
        $('dashTime').textContent = err.message;
      }
      if (err.status === 401 || err.status === 403) return;
    }
    if (flows) flowsTimer = setTimeout(() => poll(id, true), 5000);
    else metricsTimer = setTimeout(() => poll(id, false), 2000);
  }

  function sync() {
    generation++;
    clearTimeout(metricsTimer);
    clearTimeout(flowsTimer);
    clearTimeout(detailsTimer);
    ipData=null;
    ipBody.replaceChildren();
    $('ipSummary').replaceChildren();
    table = null;
    renderFlows();
    if (view.hidden || document.hidden || $('app').hidden) {
      samples = [];
      ipHistory.length=0;
      chart.replaceChildren();
      return;
    }
    $('dashTime').textContent = tr('Memuat…', 'Loading…');
    renderVitals(null);
    drawChart();
    if (!$('ipSummary').hidden) pollDetails(generation);
    if (!$('dashMiddle').hidden) poll(generation, false);
    if (admin() && !$('dashConnections').hidden) poll(generation, true);
  }

  select.onchange = () => { drawChart(); renderIP(); };
  $('flowFilter').oninput = renderFlows;
  view.addEventListener('viewchange', sync);
  document.addEventListener('visibilitychange', sync);
  new ResizeObserver(() => { if (!view.hidden) drawChart(); }).observe(chart);
})();
