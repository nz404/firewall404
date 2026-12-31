'use strict';

async function draftPacketRule(e) {
  if (!admin() || state.pending) throw Error(tr('Selesaikan perubahan tertunda.', 'Resolve pending changes first.'));
  const family = e.source.includes(':') ? 'ipv6' : 'ipv4';
  const ports = e.proto === 'tcp' || e.proto === 'udp';
  const action = ['drop', 'reject'].includes(e.action) ? 'accept' : 'drop';
  const dport = String(e.dport || '');
  const hint = tr('Periksa cakupan, urutan, dan port. Filter ini tidak membatasi IP tujuan.',
    'Review scope, order and port. This filter matches any destination IP.');
  const zoned = /^(Z|P|DEFAULT)/.test(e.rule);
  if (zoned && ports && dport) {
    await panelNav.go('interfaces/zones');
    const zone = dev => state.zones?.groups.find(g => g.interfaces.includes(dev))?.name;
    const from = zone(e.in), to = e.chain === 'input' ? 'HOST' : zone(e.out);
    if (!admin() || state.pending) throw Error(tr('Periksa kembali zona interface.', 'Check current interface zones.'));
    if (state.zones?.enabled && from && to) {
      drawZones({ from, to, family, proto: e.proto, dport, source: e.source, action });
      notify(hint);
      return;
    }
  }
  await panelNav.go('firewall/rules', true);
  const chain = e.chain === 'input' || e.action === 'redirect' ? 'input' : 'forward';
  openRuleEditor({
    name: ['Log', e.rule, e.proto, dport].filter(Boolean).join(' '),
    type: 'filter', chain, action, family, proto: ports ? e.proto : 'all', dport,
    in_if: e.in || '', out_if: chain === 'forward' ? e.out || '' : '',
    [family === 'ipv6' ? 'sources6' : 'sources']: e.source,
    enabled: false,
  });
  notify(tr('Draf filter nonaktif. Periksa protokol dan chain. ', 'Disabled filter draft. Check protocol and chain. ') +
    (zoned ? tr('Filter ini tidak dapat membuka blokir zona. ', 'This filter cannot override a zone block. ') : '') + hint);
}

(() => {
  const panel = $('packetPanel'), pause = $('packetPause'), rows = $('packetRows');
  const status = $('packetStatus'), find = $('packetFind'), verdict = $('packetVerdict'), proto = $('packetProto');
  let report, timer, generation = 0, paused = false;
  const endpoint = (ip, port) => !port ? ip : (ip.includes(':') ? '[' + ip + ']' : ip) + ':' + port;
  const kind = e => e.action === 'accept' ? 'accept' : ['drop', 'reject'].includes(e.action) ? 'block' : 'nat';

  function render() {
    rows.replaceChildren();
    if (!report?.available) return;
    const query = find.value.toLowerCase().trim();
    const items = document.createDocumentFragment();
    const labels = [...panel.querySelectorAll('th')].map(th => th.textContent);
    for (const e of report.events) {
      if (verdict.value && kind(e) !== verdict.value) continue;
      if (proto.value && !e.proto.startsWith(proto.value)) continue;
      const values = [
        new Date(e.time).toTimeString().slice(0, 8), e.action, '#' + e.rule + ' · ' + e.chain,
        e.proto.toUpperCase(), endpoint(e.source, e.sport), endpoint(e.destination, e.dport),
        [e.in, e.out].filter(Boolean).join(' → ') || '—',
      ];
      if (query && !values.join(' ').toLowerCase().includes(query)) continue;
      const row = document.createElement('tr');
      row.dataset.kind = kind(e);
      for (const value of values) row.append(el('td', value));
      const cell = el('td', '');
      const draft = action(tr('Buat rule dari baris ini', 'Create rule from this row'), () => draftPacketRule(e));
      draft.disabled = !!state.pending;
      cell.append(draft);
      row.append(cell);
      for (const td of row.cells) td.dataset.label = labels[td.cellIndex];
      items.append(row);
    }
    rows.append(items);
    status.textContent = !report.events.length
      ? tr('Aktifkan Log langsung pada rule untuk melihat paket.', 'Enable Live log on a rule to see packets.')
      : rows.childElementCount + ' / ' + report.events.length + ' · ' +
        tr('Dilewati daemon', 'Skipped by daemon') + ' ' + report.skipped;
  }

  async function poll(id) {
    try {
      const data = await api('packets');
      if (id !== generation) return;
      if (JSON.stringify(data) !== JSON.stringify(report)) {
        report = data;
        render();
        if (!data.available) status.textContent = tr('NFLOG tidak tersedia. Periksa grup 404 dan daemon.',
          'NFLOG unavailable. Check group 404 and the daemon.');
      }
    } catch (err) {
      if (id !== generation) return;
      report = null;
      render();
      status.textContent = err.message;
      if (err.status === 403 || err.status === 401) return;
    }
    if (id === generation) timer = setTimeout(() => poll(id), 1000);
  }

  function refresh() {
    generation++;
    clearTimeout(timer);
    if (!admin() || panel.hidden) {
      paused = false;
      report = null;
      rows.replaceChildren();
      status.textContent = '';
      return;
    }
    pause.textContent = paused ? tr('Lanjutkan', 'Resume') : tr('Jeda');
    pause.setAttribute('aria-pressed', String(paused));
    $('packetHelp').textContent = tr(
      'Sampel keputusan rule setiap detik. Rule lain masih bisa memblokir. Maksimal 256 baris selama 5 menit di daemon.',
      'Sampled rule decisions, updated every second. Later rules can still block traffic. The daemon keeps up to 256 rows for 5 minutes.');
    if (!paused && !document.hidden) poll(generation);
  }
  pause.onclick = () => { paused = !paused; refresh(); };
  find.oninput = verdict.onchange = proto.onchange = render;
  panel.addEventListener('viewchange', refresh);
  document.addEventListener('visibilitychange', refresh);
})();
