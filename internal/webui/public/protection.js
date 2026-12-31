'use strict';

async function drawProtection() {
  const panel = $('protectionPanel'), zones = state.zones;
  const saved = zones?.protection || {};
  const revision = state.revision;
  const data = await api('protection');
  if (category !== 'Protection' || !admin() || revision !== state.revision) return;
  const box = (tag, cls, parent = panel) => {
    const node = el(tag, '');
    node.className = cls;
    parent.append(node);
    return node;
  };
  const label = {
    ip: 'IP', ads: tr('Iklan', 'Ads'), phishing: 'Phishing', malware: 'Malware',
    apps: tr('Aplikasi', 'Apps'), doh: 'DoH IP', 'doh-domain': 'DoH DNS', dot: 'DoT',
    force: tr('DNS wajib', 'Forced DNS'),
  };
  const names = {
    'drop_v4.json': 'DROP IPv4', 'drop_v6.json': 'DROP IPv6',
    'ipblocklist.txt': 'Feodo Tracker · CC0', 'tif.txt': 'HaGeZi TIF IP',
    'tif.mini-onlydomains.txt': 'HaGeZi TIF Mini · malware + phishing',
    'fake-onlydomains.txt': tr('HaGeZi Fake · toko palsu', 'HaGeZi Fake · scam shops'),
    'light-onlydomains.txt': 'HaGeZi Light', 'native.tiktok.extended-onlydomains.txt': 'HaGeZi TikTok Extended',
    'doh.txt': 'HaGeZi DoH IP', 'doh-onlydomains.txt': 'HaGeZi DoH DNS',
  };
  function describe(s) {
    const known = data.Catalog.some(c => c.url === s.url);
    return label[s.kind] + ' · ' + (known ? names[s.url.split('/').pop()] || s.url : s.url);
  }
  panel.replaceChildren();
  const top = box('div', 'actions protectTop');
  top.append(el('h3', tr('Mode proteksi', 'Protection modes')));
  panel.append(el('p', tr('DNS memerlukan resolver aktif di zona yang dipilih. VPN, DoH tak dikenal, dan domain baru bisa lolos.',
    'Enable gateway DNS in each selected zone. VPNs, unknown DoH providers and new domains can bypass filtering.')));
  if (state.allowlist?.split(',').some(v => v.trim().endsWith('/0')))
    panel.append(el('strong', tr('Allowlist /0 mengecualikan seluruh keluarga alamat dari daftar IP termasuk DoH.',
      'A /0 allowlist exempts that entire address family from IP lists, including DoH IPs.')));
  const fields = box('fieldset', 'protectFields');
  fields.disabled = !!state.pending;
  const modes = box('div', 'protectGrid', fields), select = {};
  for (const key of ['ip', 'lan', 'dmz']) {
    const field = el('label', key === 'ip' ? tr('Daftar IP', 'IP feeds') : key.toUpperCase() + ' DNS');
    const node = box('select', '', field);
    node.id = 'protect-' + key;
    for (const [value, title] of [['off', tr('Mati', 'Off')], ['monitor', 'Monitor'], ['block', tr('Blokir', 'Block')]])
      node.add(new Option(title, value));
    node.value = saved[key] || 'off';
    modes.append(field);
    select[key] = node;
  }
  function toggle(parent, title, checked) {
    const field = box('label', 'protectToggle', parent);
    const node = box('input', '', field);
    node.type = 'checkbox';
    node.checked = !!checked;
    field.append(title);
    return node;
  }
  fields.append(el('h4', tr('Kontrol LAN tambahan · mode Blokir', 'Additional LAN controls · Block mode')));
  const extras = box('div', 'protectGrid', fields);
  const force = toggle(extras, tr('Paksa DNS gateway', 'Enforce gateway DNS'), saved.force);
  const dot = toggle(extras, tr('Blokir DoT', 'Block DoT'), saved.dot);
  const doh = toggle(extras, tr('Blokir DoH dikenal', 'Block known DoH'), saved.doh);
  fields.append(el('small', tr('DNS wajib mengalihkan IPv4 port 53 dan menolak DNS IPv6 eksternal. DoH memakai daftar IP dan domain HaGeZi.',
    'Forced DNS redirects IPv4 port 53 and denies external IPv6 DNS. DoH uses HaGeZi IP and domain lists.')));
  fields.append(el('h4', tr('Sumber gratis', 'Free feeds')));
  const feeds = box('div', 'protectGrid', fields);
  const options = data.Catalog.filter(s => !s.kind.startsWith('doh')).map(s =>
    [s, toggle(feeds, describe(s), saved.feeds?.some(v => v.url === s.url))]);
  fields.append(el('small', tr('DROP gratis dengan syarat khusus, bukan open source. HaGeZi GPL-3.0. Periksa syarat tiap sumber sebelum mengaktifkannya.',
    'DROP is free under restricted terms and is not open source. HaGeZi uses GPL-3.0. Review each provider’s terms before enabling.')));
  const links = box('div', 'actions', fields);
  for (const [title, url] of [['DROP', 'https://www.spamhaus.org/blocklists/drop-fair-use-policy/'],
    ['HaGeZi', 'https://github.com/hagezi/dns-blocklists#disclaimer'], ['Feodo Tracker', 'https://abuse.ch/terms-of-use/']]) {
    const link = el('a', title);
    link.href = url;
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    links.append(link);
  }
  const update = () => {
    for (const item of [force, dot, doh]) item.disabled = select.lan.value !== 'block';
    for (const [source, item] of options) item.disabled = source.kind === 'ip' ?
      select.ip.value === 'off' : select.lan.value === 'off' && select.dmz.value === 'off';
  };
  for (const item of Object.values(select)) item.onchange = update;
  update();
  fields.append(el('h4', tr('Sumber khusus dan pengecualian', 'Custom feeds and exceptions')));
  const area = (title, value, hint, parent = fields) => {
    const field = box('label', '', parent);
    field.append(title);
    const input = box('textarea', '', field);
    input.rows = 3;
    input.value = value.join('\n');
    input.placeholder = hint;
    return input;
  };
  const custom = area(tr('Sumber HTTPS gratis pilihan Anda · satu per baris', 'Your free HTTPS feeds · one per line'),
    (saved.feeds || []).filter(s => !data.Catalog.some(c => c.url === s.url)).map(s => s.kind + ' ' + s.url),
    'ip https://feeds.example.org/networks.txt\nmalware https://feeds.example.org/domains.txt');
  fields.append(el('small', tr('Kategori ip, malware, phishing, ads, apps. Hanya daftar gratis yang izinnya sudah Anda periksa. Tanpa token atau parameter URL.',
    'Use ip, malware, phishing, ads or apps. Only use free sources whose terms you verified. No tokens or query parameters.')));
  const exceptions = box('div', 'protectGrid', fields);
  const apps = area(tr('Domain aplikasi', 'App domains'), saved.apps || [], 'app.example.org', exceptions);
  const allow = area(tr('Izinkan IP atau domain', 'Allowed IPs or domains'), saved.allow || [], 'safe.example.org', exceptions);
  const list = field => [...new Set(field.value.toLowerCase().split(/[\s,]+/).filter(Boolean))];
  async function review(p) {
    if (revision !== state.revision) throw Error(tr('Muat ulang', 'Refresh'));
    if (!p && !saved.ip) throw Error(tr('Proteksi sudah mati', 'Protection is already off'));
    const draft = structuredClone(zones || {enabled: false, groups: []});
    if (p) draft.protection = p;
    else delete draft.protection;
    await reviewChange('zones/preview', 'zones/apply', {zones: (draft.groups?.length || p) ? draft : null},
      tr('Terapkan proteksi', 'Apply protection'));
  }
  const submit = action(tr('Tinjau perubahan'), async () => {
    const ip = select.ip.value, lan = select.lan.value, dmz = select.dmz.value;
    if ([ip, lan, dmz].every(m => m === 'off')) return review(null);
    const feeds = options.filter(([,node]) => node.checked && !node.disabled).map(([s]) => s);
    for (const line of custom.value.trim().split(/\n/).filter(s => s.trim())) {
      const [kind, url, extra] = line.trim().split(/\s+/);
      if (!['ip','malware','phishing','ads','apps'].includes(kind) || extra || !url)
        throw Error(tr('Format sumber tidak valid', 'Invalid feed format'));
      if (kind === 'ip' ? ip !== 'off' : lan !== 'off' || dmz !== 'off') feeds.push({kind,url});
    }
    if (ip !== 'off' && !feeds.some(s => s.kind === 'ip')) throw Error(tr('Pilih sumber IP', 'Select an IP feed'));
    await review({ip, lan, dmz, feeds, allow: list(allow), apps: lan !== 'off' || dmz !== 'off' ? list(apps) : [],
      force: !force.disabled && force.checked, dot: !dot.disabled && dot.checked, doh: !doh.disabled && doh.checked});
  });
  submit.className = 'primary';
  submit.id = 'protectReview';
  fields.append(submit);
  const heading = box('div', 'actions protectHeading');
  const title = el('h3', tr('Status dan kecocokan', 'Status and matches'));
  title.tabIndex = -1;
  heading.append(title);
  top.append(action(tr('Lihat status', 'View status'), () => {
    title.focus({preventScroll: true});
    heading.scrollIntoView({block: 'start'});
  }));
  const status = box('div', 'protectFields');
  const locale = language === 'id' ? 'id-ID' : 'en-GB';
  function reportTable(title, columns) {
    const table = box('table', 'protectTable', status);
    table.createCaption().textContent = title;
    const head = table.createTHead().insertRow();
    for (const name of columns) {
      const th = el('th', name);
      th.scope = 'col';
      head.append(th);
    }
    const body = table.createTBody();
    return values => {
      const row = body.insertRow();
      row.className = 'protectItem';
      return values.map((value, i) => {
        const cell = row.insertCell();
        cell.dataset.label = columns[i];
        cell.textContent = value;
        return cell;
      });
    };
  }
  function render(result) {
    status.replaceChildren();
    const sources = {...label};
    if (result.Feeds.length) {
      const feedRow = reportTable(tr('Statistik sumber', 'Feed statistics'), [
        tr('Sumber', 'Source'), tr('Terakhir diperbarui', 'Last updated'),
        tr('Entri', 'Entries'), tr('Kecocokan', 'Hits'), 'Status',
      ]);
      for (const f of result.Feeds) {
        sources[f.ID] = describe(f.Source);
        const cells = feedRow([sources[f.ID], f.Updated ? new Date(f.Updated).toLocaleString(locale) : '—',
          f.Count.toLocaleString(locale), f.Hits.toLocaleString(locale), '']);
        const stateLabel = !f.Updated ? tr('Belum ada data', 'No data yet') :
          f.Stale ? tr('Basi', 'Stale') : f.Failed ? tr('Pembaruan gagal', 'Update failed') : tr('Tersedia', 'Available');
        const tag = el('span', stateLabel);
        tag.className = 'badge ' + (f.Stale || f.Failed || !f.Updated ? 'off' : 'active');
        cells[4].append(tag);
        if (f.Failed) cells[4].append(el('small', tr('Gagal memperbarui. Daftar lama dipertahankan jika tersedia.',
          'Update failed. Keeping previous data if available.')));
      }
    } else status.append(el('small', tr('Belum ada statistik sumber.', 'No feed statistics yet.')));
    status.append(el('small', tr('Pembaruan setiap 6 jam setelah konfirmasi. Log maksimal 256 baris selama 5 menit.',
      'Refresh every 6 hours after confirmation. Logs retain up to 256 entries for 5 minutes.')));
    if (!result.Logging) status.append(el('strong', tr('NFLOG tidak tersedia. Log IP tidak aktif.', 'NFLOG unavailable. IP logging is inactive.')));
    for (const key of ['apps','force','dot']) if (result.Hits[key]) status.append(el('small', label[key] + ' · ' + result.Hits[key] + ' hits'));
    if (!result.Events.length) {
      status.append(el('small', tr('Belum ada kecocokan terbaru.', 'No recent matches.')));
      return;
    }
    const eventRow = reportTable(tr('Kecocokan terbaru', 'Recent matches'), [
      tr('Waktu', 'Time'), tr('Klien', 'Client'), tr('Tujuan', 'Target'),
      tr('Sumber', 'Source'), tr('Tindakan', 'Action'), tr('Pengecualian', 'Exception'),
    ]);
    for (const event of result.Events) {
      const cells = eventRow([new Date(event.Time).toLocaleTimeString(locale), event.Client, event.Target,
        sources[event.Source] || event.Source, event.Action, '—']);
      if (zones?.protection && !state.pending && !['force','dot'].includes(event.Source) && !saved.allow?.includes(event.Target)) {
        const button = action(tr('Izinkan', 'Allow'), async () => review({...saved, allow: [...(saved.allow || []), event.Target]}));
        button.setAttribute('aria-label', button.textContent + ' · ' + event.Target);
        cells[5].replaceChildren(button);
      }
    }
  }
  heading.append(action(tr('Segarkan status', 'Refresh status'), async () => render(await api('protection'))));
  render(data);
}
