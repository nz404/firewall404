'use strict';

async function showWGClient(server, peer, label) {
  const title = tr('Ekspor kunci privat klien', 'Export client private key');
  const data = await secure('wg/client', {server, peer}, title, false, true);
  if (location.hash !== '#/vpn/wireguard') return;
  const dialog = document.createElement('dialog');
  dialog.className = 'wgExport';
  const img = new Image();
  img.alt = 'WireGuard QR';
  img.src = 'data:image/png;base64,' + data.qr;
  const link = el('a', tr('Unduh konfigurasi', 'Download configuration'));
  link.download = 'wg404.conf';
  link.href = URL.createObjectURL(new Blob([data.profile], {type:'text/plain'}));
  const heading = el('h2', title), actions = el('div', '');
  heading.id = 'wgExportTitle';
  dialog.setAttribute('aria-labelledby', heading.id);
  dialog.setAttribute('aria-describedby', 'wgExportWarning');
  actions.className = 'actions';
  actions.append(link, action(tr('Tutup', 'Close'), () => dialog.close()));
  const warning = el('p', tr(
    'Rahasiakan QR dan file ini. Jendela ditutup dalam 60 detik.',
    'Keep this QR and file private. This window closes in 60 seconds.'));
  warning.id = 'wgExportWarning';
  dialog.append(heading, el('strong', label), warning, img, actions);
  const close = () => dialog.close();
  const timer = setTimeout(close, 60000);
  window.addEventListener('pagehide', close);
  window.addEventListener('hashchange', close);
  dialog.onclose = () => {
    clearTimeout(timer);
    window.removeEventListener('pagehide', close);
    window.removeEventListener('hashchange', close);
    URL.revokeObjectURL(link.href);
    img.removeAttribute('src');
    dialog.replaceChildren();
    dialog.remove();
  };
  document.body.append(dialog);
  dialog.showModal();
}

async function drawWireGuard() {
  const box = $('wgPanel'), zones = structuredClone(state.zones), revision = state.revision;
  box.replaceChildren();
  if (!zones?.enabled || state.pending) {
    box.append(el('p', tr('Aktifkan zona dan konfirmasi perubahan dahulu.',
      'Enable interface zones and confirm pending changes first.')));
    return;
  }
  const servers = zones.wireguard || [];
  if (!servers.length && zones.groups.some(g => g.name === 'VPN')) {
    box.append(el('p', tr('Ganti nama zona VPN kustom lebih dahulu.', 'Rename the existing custom VPN zone first.')));
    return;
  }
  const list = el('div', ''), report = el('div', ''), bar = el('div', '');
  bar.className = 'actions wgControls';
  report.className = 'wgReport';
  list.className = 'wgDraft';
  box.append(el('p', tr(
    'Gunakan subnet privat yang belum dipakai. Izinkan port UDP server dari WAN ke HOST di Zona. Atur akses VPN, forwarding dan NAT secara terpisah.',
    'Use an unused private subnet. Allow the server UDP port from WAN to HOST in Zones. Configure VPN access, forwarding and NAT separately.')),
    el('small', tr('Perubahan server menyambungkan ulang semua peer server itu. Gunakan backup terenkripsi di Riwayat.',
      'Server changes reconnect its peers. Use encrypted backups in History.')), report,
    el('h3', tr('Draf konfigurasi', 'Configuration draft')), list, bar);

  function fieldsFor(row, specs) {
    const grid = el('div', '');
    grid.className = 'linuxInputs';
    const toggle = document.createElement('input'), label = el('label', '');
    toggle.type = 'checkbox';
    toggle.checked = row.enabled;
    toggle.onchange = () => { row.enabled = toggle.checked; };
    label.append(toggle, tr('Aktif', 'Enabled'));
    grid.append(label);
    for (const [key, title, example] of specs) {
      const field = el('label', title), input = document.createElement('input');
      input.value = row[key] || '';
      input.placeholder = example;
      if (key === 'port') input.type = 'number';
      input.oninput = () => { row[key] = key === 'port' ? Number(input.value) : input.value.trim(); };
      field.append(input);
      grid.append(field);
    }
    return grid;
  }
  function render() {
    list.replaceChildren();
    if (!servers.length) list.append(el('p', tr('Belum ada server dalam draf.', 'No servers in the draft.')));
    for (const [index, s] of servers.entries()) {
      const card = el('section', ''), controls = el('div', '');
      card.className = 'wgServer';
      controls.className = 'actions';
      card.append(el('h4', tr('Server VPN', 'VPN server') + ' ' + (index + 1)), fieldsFor(s, [
        ['name', 'Interface', 'wg404a'], ['port', 'UDP', '51820'],
        ['endpoint', tr('Alamat publik', 'Public endpoint'), 'vpn.example.org'],
        ['ipv4', 'IPv4 CIDR', '10.88.0.1/24'], ['ipv6', 'IPv6 CIDR', 'fd88::1/64']
      ]), el('small', tr('Kunci publik', 'Public key') + ' · ' + s.key));
      for (const [number, p] of (s.peers || []).entries()) {
        const peer = el('section', '');
        peer.className = 'wgPeer';
        peer.append(el('h5', 'Peer ' + (number + 1)), fieldsFor(p, [
          ['name', tr('Nama', 'Name'), 'Phone'], ['ipv4', 'IPv4', '10.88.0.2'], ['ipv6', 'IPv6', 'fd88::2'],
          ['routes', tr('Rute klien (default hanya server)', 'Client routes (server only by default)'), '10.88.0.0/24, fd88::/64']
        ]), el('small', tr('Kunci publik', 'Public key') + ' · ' + p.key),
        action(tr('Hapus peer', 'Delete peer'), () => { s.peers.splice(s.peers.indexOf(p), 1); render(); }, true));
        card.append(peer);
      }
      controls.append(action(tr('Tambah peer', 'Add peer'), async () => {
        const {key} = await api('wg/new', {server:s.key});
        (s.peers ||= []).push({key, enabled:true, name:''});
        render();
      }), action(tr('Hapus server', 'Delete server'), () => {
        servers.splice(servers.indexOf(s), 1);
        render();
      }, true));
      card.append(controls);
      list.append(card);
    }
  }
  const review = action(tr('Tinjau perubahan', 'Review changes'), async () => {
    if (revision !== state.revision) throw Error(tr('Muat ulang', 'Reload'));
    const next = structuredClone(zones);
    next.groups = next.groups.filter(g => g.name !== 'VPN');
    if (servers.length) {
      next.groups.push({name:'VPN', interfaces:servers.map(s => s.name)});
      next.wireguard = servers;
    } else {
      delete next.wireguard;
      if ([...(next.rules || []), ...(next.policies || [])].some(r => r.from === 'VPN' || r.to === 'VPN'))
        throw Error(tr('Hapus rule dan kebijakan VPN di Zona dahulu.', 'Remove VPN rules and policies in Zones first.'));
    }
    await reviewChange('zones/preview', 'zones/apply', {zones:next}, tr('Terapkan WireGuard', 'Apply WireGuard'));
  });
  review.className = 'primary';
  bar.append(action(tr('Tambah server', 'Add server'), async () => {
    const {key} = await api('wg/new', {});
    servers.push({key, name:'wg404' + servers.length, enabled:false, port:51820 + servers.length, endpoint:''});
    render();
  }), review);
  render();

  async function refresh() {
    const header = el('div', '');
    header.className = 'actions';
    header.append(el('h3', tr('Status terkonfirmasi', 'Confirmed status')),
      action(tr('Segarkan status', 'Refresh status'), refresh));
    report.replaceChildren(header);
    const {stats} = await api('wg/status', {});
    if (report.firstChild !== header) return;
    const locale = language === 'id' ? 'id-ID' : 'en-GB';
    const labels = ['Peer', tr('Handshake terakhir', 'Last handshake'), 'RX', 'TX', tr('Klien', 'Client')];
    for (const s of state.zones?.wireguard || []) {
      const table = el('table', ''), caption = table.createCaption();
      const badge = el('span', s.enabled ? tr('Aktif', 'Enabled') : tr('Nonaktif', 'Disabled'));
      badge.className = 'badge ' + (s.enabled ? 'active' : 'off');
      caption.append(el('strong', s.name), badge, el('small', 'UDP ' + s.port));
      report.append(table);
      if (!s.peers?.length) {
        table.createTBody().insertRow().insertCell().textContent = tr('Belum ada peer.', 'No peers yet.');
        continue;
      }
      const headings = table.createTHead().insertRow();
      for (const title of labels) {
        const th = el('th', title);
        th.scope = 'col';
        headings.append(th);
      }
      const body = table.createTBody();
      for (const p of s.peers) {
        const row = body.insertRow(), stat = stats?.[p.key];
        const cells = labels.map(label => {
          const cell = row.insertCell();
          cell.dataset.label = label;
          return cell;
        });
        cells[0].append(el('strong', p.name));
        if (stat) {
          cells[1].textContent = stat.handshake ? new Date(stat.handshake).toLocaleString(locale) : tr('Belum pernah', 'Never');
          cells[2].textContent = stat.rx.toLocaleString(locale) + ' B';
          cells[3].textContent = stat.tx.toLocaleString(locale) + ' B';
          const label = s.name + ' · ' + p.name;
          const button = action(tr('Config dan QR', 'Config and QR'), () => showWGClient(s.key, p.key, label));
          button.setAttribute('aria-label', button.textContent + ' · ' + label);
          cells[4].append(button);
        } else {
          cells[1].textContent = tr('Nonaktif', 'Disabled');
          for (const cell of cells.slice(2)) cell.textContent = '—';
        }
      }
    }
  }
  if (servers.length) await refresh();
}
