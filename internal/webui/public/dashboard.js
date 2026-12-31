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

  function renderMetrics(data) {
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
    $('dashTime').textContent = tr('Diperbarui ', 'Updated ') + new Date(data.time).toLocaleTimeString(locale());
  }

  function renderFlows() {
    const rows = $('flowRows');
    rows.replaceChildren();
    if (!table?.available) {
      $('flowStatus').textContent = table ? tr('Conntrack tidak tersedia', 'Conntrack unavailable') : '';
      return;
    }
    const filter = $('flowFilter').value.trim().toLowerCase();
    const fragment = document.createDocumentFragment();
    const labels = [...$('dashConnections').querySelectorAll('th')].map(th => th.textContent);
    for (const f of table.rows) {
      const cells = [f.proto, f.source, f.destination, f.state || missing, f.ttl == null ? missing : f.ttl + ' s'];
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
    $('flowStatus').textContent = 'Conntrack · ' + rows.childElementCount + ' / ' + table.rows.length +
      (table.limited ? tr(' · Sebagian data', ' · Partial sample') : '') +
      tr(' · Setiap 5 detik', ' · Every 5 seconds');
  }

  async function poll(id, flows) {
    try {
      const data = await api(flows ? 'conntrack' : 'dashboard');
      if (generation !== id) return;
      if (flows) { table = data; renderFlows(); }
      else renderMetrics(data);
    } catch (err) {
      if (generation !== id) return;
      if (flows) {
        table = null;
        renderFlows();
        $('flowStatus').textContent = err.message;
      } else {
        samples = [];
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
    table = null;
    renderFlows();
    if (view.hidden || document.hidden || $('app').hidden) {
      samples = [];
      chart.replaceChildren();
      return;
    }
    $('dashTime').textContent = tr('Memuat…', 'Loading…');
    renderVitals(null);
    drawChart();
    if (!$('dashMiddle').hidden) poll(generation, false);
    if (admin() && !$('dashConnections').hidden) poll(generation, true);
  }

  select.onchange = drawChart;
  $('flowFilter').oninput = renderFlows;
  view.addEventListener('viewchange', sync);
  document.addEventListener('visibilitychange', sync);
  new ResizeObserver(() => { if (!view.hidden) drawChart(); }).observe(chart);
})();
