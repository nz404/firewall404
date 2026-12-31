'use strict';

function serviceError(message) {
  if (!message || language !== 'id') return message;
  const messages = {
    'DNS port 53 in use (check systemd-resolved or dnsmasq)': 'Port DNS 53 sudah digunakan. Periksa systemd-resolved atau dnsmasq.',
    'DHCP port 67 in use': 'Port DHCP 67 sudah digunakan.',
    'another DHCP server replied on the selected network': 'Server DHCP lain merespons pada jaringan yang dipilih.',
    'choose a unique LAN/DMZ interface and its IPv4 address with prefix': 'Pilih interface LAN atau DMZ yang unik beserta alamat IPv4 dan prefiksnya.',
    'overlapping service networks': 'Subnet layanan bertumpang tindih.',
    'invalid DHCP pool, gateway or DNS list': 'Pool DHCP, gateway atau daftar DNS tidak valid.',
    'maximum 4096 DHCP addresses': 'Maksimum 4096 alamat DHCP.',
    'invalid DHCP DNS server': 'Alamat DNS untuk klien DHCP tidak valid.',
    'use unique unicast MACs and free addresses outside the pool': 'Gunakan MAC unicast unik dan alamat kosong di luar pool.',
    'DNS requires 1-4 forwarders': 'DNS memerlukan 1–4 penerus.',
    'invalid forwarder': 'Alamat penerus DNS tidak valid.',
    'DNS forwarding loop': 'DNS tidak dapat diteruskan ke alamat sendiri.',
    'invalid or duplicate override': 'Pemetaan host tidak valid atau duplikat.',
    'invalid host name': 'Nama host tidak valid.',
    'service address mismatch': 'Alamat tidak cocok dengan interface aktif.',
    'local DNS forwarder refused': 'Alamat lokal tidak dapat menjadi penerus DNS.',
    'dnsmasq unavailable. Run sudo firewall404-activate --modules (4)': 'Pasang dnsmasq dengan sudo firewall404-activate --modules (4).',
    'dnsmasq stopped': 'dnsmasq berhenti.',
  };
  return messages[message.replace(/^daemon: /, '')] || message;
}

function drawServices() {
  const panel = $('servicePanel'), zones = state.zones;
  const status = el('span', ''), leases = el('div', ''), header = el('div', '');
  header.className = 'ruleTitle';
  leases.className = 'leaseList dhcpOnly';
  header.append(el('h3', 'dnsmasq · IPv4'), status);
  panel.replaceChildren(header);
  const refresh = async () => {
    const data = await api('services');
    const missing = data.Error?.includes('dnsmasq unavailable');
    if (header.isConnected) {
      for (const path of ['services/dhcp', 'services/dns']) panelNav.availability(path, !missing);
    }
    status.className = data.Error ? 'status' : 'badge ' + (data.Running ? 'active' : 'off');
    status.textContent = serviceError(data.Error) || (data.Running ? tr('Aktif', 'Running') : tr('Nonaktif'));
    leases.replaceChildren();
    if (!data.Leases?.length) {
      leases.append(el('small', tr('Tidak ada lease aktif.', 'No active leases.')));
      return;
    }
    const table = el('table', ''), labels = ['Interface', 'IPv4', 'MAC', 'Host', tr('Berakhir', 'Expires')];
    const row = table.createTHead().insertRow();
    table.setAttribute('aria-labelledby', 'leaseHeading');
    for (const label of labels) {
      const th = el('th', label);
      th.scope = 'col';
      row.append(th);
    }
    const body = table.createTBody();
    for (const lease of data.Leases) {
      const line = body.insertRow();
      const expires = new Date(lease.Expires * 1000).toLocaleString(language === 'id' ? 'id-ID' : 'en-GB');
      [lease.Device, lease.IP, lease.MAC, lease.Host, expires].forEach((value, i) => {
        const cell = line.insertCell();
        cell.dataset.label = labels[i];
        cell.textContent = value || '—';
      });
    }
    leases.append(table);
  };
  run(refresh)();
  if (!zones?.enabled) {
    panel.append(el('p', tr('Aktifkan zona LAN atau DMZ terlebih dahulu.', 'Enable zones and assign LAN or DMZ first.')));
    return;
  }
  const saved = zones.services;
  const read = [];
  function input(parent, label, value, hint) {
    const field = el('label', label), node = document.createElement('input');
    node.value = value || '';
    node.placeholder = hint || '';
    node.disabled = !!state.pending;
    field.append(node);
    parent.append(field);
    return node;
  }
  function toggle(parent, label, checked) {
    const field = el('label', ''), node = document.createElement('input');
    node.type = 'checkbox';
    node.checked = !!checked;
    node.disabled = !!state.pending;
    field.append(node, label);
    parent.append(field);
    return node;
  }
  const list = field => field.value.trim().split(/[\s,]+/).filter(Boolean);
  function pairs(field, first, second) {
    return list(field).map(value => {
      const pair = value.split('=');
      if (pair.length !== 2 || !pair[0] || !pair[1]) throw Error(field.placeholder);
      return { [first]: pair[0].toLowerCase(), [second]: pair[1] };
    });
  }
  panel.append(el('p', tr(
    'Gunakan alamat IPv4 tetap. Pastikan tidak ada server DHCP lain. Kosongkan semua centang untuk mematikan layanan.',
    'Use fixed IPv4 addresses. Check for other DHCP servers first. Clear all checkboxes to stop both services.')));
  for (const group of zones.groups) {
    if (!['LAN', 'DMZ'].includes(group.name)) continue;
    for (const dev of group.interfaces) {
      const old = saved?.scopes.find(s => s.device === dev);
      const ip = (inventory.Addresses || []).find(a => a.Step?.name === dev && !a.Step.cidr.includes(':'))?.Step.cidr;
      const box = el('div', ''), bar = el('div', ''), fields = el('div', '');
      box.className = 'serviceScope';
      bar.className = 'actions';
      fields.className = 'linuxInputs dhcpOnly';
      bar.append(el('strong', group.name + ' · ' + dev));
      const d = old?.dhcp;
      const dns = toggle(bar, 'DNS', old?.dns), dhcp = toggle(bar, 'DHCP', d);
      box.append(bar);
      const addr = input(box, 'IPv4 / CIDR', old?.address || ip, '192.168.1.1/24');
      const start = input(fields, tr('Awal pool', 'Pool start'), d?.start, '192.168.1.100');
      const end = input(fields, tr('Akhir pool', 'Pool end'), d?.end, '192.168.1.200');
      const gateway = input(fields, 'Gateway', d?.gateway || ip?.split('/')[0]);
      const servers = input(fields, tr('DNS klien', 'Client DNS'), d?.servers.join(', '), '192.168.1.1');
      const fixed = input(fields, tr('Lease statis di luar pool', 'Reservations outside pool'),
        d?.static?.map(r => r.mac + '=' + r.ip).join(', '), '02:00:00:00:00:01=192.168.1.20');
      box.append(fields);
      dhcp.onchange = () => { fields.hidden = !dhcp.checked; };
      dhcp.onchange();
      panel.append(box);
      read.push(() => {
        if (!dns.checked && !dhcp.checked) return null;
        const scope = { device: dev, address: addr.value.trim(), dns: dns.checked };
        if (dhcp.checked) scope.dhcp = {
          start: start.value.trim(), end: end.value.trim(), gateway: gateway.value.trim(),
          servers: list(servers), static: pairs(fixed, 'mac', 'ip'),
        };
        return scope;
      });
    }
  }
  if (!read.length) panel.append(el('p', tr('Pilih interface LAN atau DMZ.', 'Assign a LAN or DMZ interface.')));
  const resolver = el('div', '');
  resolver.className = 'resolverFields dnsOnly';
  resolver.append(el('h4', tr('Resolver DNS', 'DNS resolver')));
  panel.append(resolver);
  const upstream = input(resolver, tr('Penerus DNS', 'DNS forwarders'), saved?.forwarders?.join(', '), '192.0.2.53, 192.0.2.54');
  upstream.parentElement.id = 'dnsForwarders';
  const hosts = input(resolver, tr('Pemetaan host', 'Host overrides'), saved?.hosts?.map(h => h.name + '=' + h.ip).join(', '),
    'printer.home.arpa=192.168.1.20');
  const poolHint = el('small', tr('Pisahkan entri dengan koma. Lease berlaku satu jam.',
    'Separate entries with commas. Leases last one hour.'));
  poolHint.className = 'dhcpOnly';
  resolver.append(el('small', tr('Gunakan 1–4 penerus DNS. Pisahkan entri dengan koma.',
    'Use 1–4 DNS forwarders. Separate entries with commas.')));
  panel.append(poolHint);
  if (!state.pending && read.length) {
    panel.append(el('small', tr('DHCP dan DNS ditinjau bersama. Draf tetap ada saat berpindah di antara kedua tab.',
      'Review includes both DHCP and DNS. Switching between these two tabs keeps your draft.')));
    const review = action(tr('Tinjau DHCP & DNS', 'Review DHCP & DNS'), async () => {
      const draft = structuredClone(zones);
      const scopes = read.map(fn => fn()).filter(Boolean);
      if (scopes.length) {
        draft.services = { scopes };
        if (scopes.some(s => s.dns)) {
          draft.services.forwarders = list(upstream);
          draft.services.hosts = pairs(hosts, 'name', 'ip');
        }
      } else delete draft.services;
      try {
        await reviewChange('zones/preview', 'zones/apply', {zones: draft}, tr('Terapkan DHCP dan DNS', 'Apply DHCP and DNS'));
      } catch (err) {
        throw Error(serviceError(err.message));
      }
    });
    review.className = 'primary';
    review.id = 'serviceReview';
    panel.append(review);
  }
  const head = el('div', '');
  head.className = 'actions dhcpOnly';
  const title = el('h3', tr('Lease aktif', 'Active leases'));
  title.id = 'leaseHeading';
  head.append(title, action(tr('Segarkan lease', 'Refresh leases'), refresh));
  panel.append(head, leases);
}
