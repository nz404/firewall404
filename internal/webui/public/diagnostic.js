'use strict';

function drawDiagnostics(page) {
  const panel = $('diagnosticPanel');
  if (!admin() || (panel.childElementCount && panel.dataset.view === page + language)) return;
  panel.dataset.view = page + language;
  panel.replaceChildren();
  const form = el('form',''), inputs = el('div',''), buttons = el('div','');
  const outcome = el('p',''), output = el('pre',''), table = el('table','');
  const details = el('div','');
  const states = {
    ok: 'OK', failed: tr('Gagal', 'Failed'), timeout: tr('Waktu habis','Timed out'),
    unsupported: tr('Tidak didukung','Unsupported'), invalid: tr('Tujuan atau interface tidak valid','Invalid destination or interface'),
    blocked: tr('Selesaikan perubahan, aktifkan firewall, dan tunggu pembaruan modul.','Resolve pending changes, resume protection and wait for module updates.'),
    unknown: tr('Tidak diketahui','Unknown'), off: tr('Mati','Off'),
    limited: tr('Hasil dipotong','Output truncated'), high: tr('Tinggi','High'),
    unsynced: tr('Belum sinkron','Unsynchronized'), busy: tr('Sibuk, coba lagi nanti','Busy, retry shortly'),
    lookupFailed: tr('Resolusi DNS gagal','DNS lookup failed'), unreachable: tr('Koneksi gagal','Connection failed'),
    noMatch: tr('Tidak ada kecocokan yang jelas','No obvious match'),
  };
  const units = { web: 'Firewall 404 Web', daemon: 'Firewall 404 Daemon', dns: 'DNS / DHCP', routing: 'FRR', inspection: 'Suricata', ha: 'HA' };
  const names = { ...units, gateway:'Gateway', dnsLookup:'DNS', internet:'Internet', ram:'RAM', disk:tr('Disk','Disk'), clock:tr('Waktu server','Server time') };
  const hints = {
    gateway: tr('Periksa rute default dan respons ICMP.','Check the default route and ICMP replies.'),
    dnsLookup: tr('Periksa resolver dan akses port 53.','Check the resolver and port 53 access.'),
    internet: tr('Periksa WAN, routing dan akses TCP 443.','Check WAN, routing and TCP 443 access.'),
    disk: tr('Periksa ruang kosong dan retensi log.','Check free space and log retention.'),
    ram: tr('Periksa beban proses dan modul.','Review process and module memory use.'),
    clock: tr('Periksa layanan NTP.','Check the NTP service.'),
  };
  const devices = state.interfaces.map(v => [v,v]);
  const unitChoices = Object.entries(units);
  const field = (key, title, choices, optional = false) => {
    const label = el('label',title), node = el(choices ? 'select' : 'input','');
    node.name = key;
    node.required = !optional;
    if (choices) for (const [value,text] of choices) node.add(new Option(text,value));
    else {
      node.maxLength = key === 'filter' ? 48 : 253;
      node.autocomplete = 'off';
      if (key === 'port') { node.inputMode = 'numeric'; node.pattern = '[1-9][0-9]{0,4}'; }
    }
    label.append(node);
    inputs.append(label);
    return node;
  };
  const note = (id,en) => panel.append(el('p',tr(id,en)));
  const toolNames = {
    ping:'Ping', trace:'Traceroute', dns:tr('Pencarian DNS','DNS lookup'), tcp:tr('Tes port TCP','TCP port test'),
    listen:tr('Port listen','Listening ports'), connections:tr('Koneksi aktif','Active connections'),
    neighbors:'ARP / NDP', routes:tr('Tabel routing','Routing tables'),
  };
  const picker = keys => field('tool',tr('Alat','Tool'),keys.map(k=>[k,toolNames[k]]));
  if (page === 'probes') {
    const tool = picker(['ping','trace','dns','tcp']);
    const family = field('family','IP',[['4','IPv4'],['6','IPv6']]);
    const rebuild = () => {
      while (inputs.children.length > 2) inputs.lastChild.remove();
      field('host',tool.value === 'dns' ? tr('Nama domain','Domain name') : tr('Host atau IP','Host or IP'));
      if (tool.value === 'dns') field('server',tr('IP DNS (opsional)','DNS server IP (optional)'),null,true);
      else if (tool.value === 'tcp') field('port','Port');
      else field('device',tr('Interface sumber','Source interface'),[['',tr('Otomatis','Automatic')],...devices],true);
      family.parentElement.firstChild.data = tool.value === 'dns' ? tr('Jenis jawaban','Answer family') : 'IP';
      clear();
    };
    tool.onchange = rebuild;
    rebuild();
    note('Satu tujuan per tes. Gunakan hanya untuk jaringan yang Anda kelola.','Test one destination at a time. Only test networks you administer.');
  } else if (page === 'tables') {
    picker(['listen','connections','neighbors','routes']).onchange = clear;
    note('Koneksi aktif diambil dari maksimal 128 entri conntrack.','Active connections show up to 128 conntrack entries.');
  } else if (page === 'why') {
    note('Perkiraan untuk koneksi baru sesudah DNAT. Tujuan lokal memakai INPUT. Untuk FORWARD pilih interface keluar.','Estimate for a new connection after DNAT. Local destinations use INPUT. For FORWARD choose an egress interface.');
    field('source',tr('IP sumber','Source IP'));
    field('destination',tr('IP tujuan','Destination IP'));
    const proto = field('protocol',tr('Protokol','Protocol'),[['tcp','TCP'],['udp','UDP'],['icmp','ICMP / ICMPv6']]);
    const port = field('port',tr('Port tujuan','Destination port'));
    proto.onchange = () => { port.disabled = port.parentElement.hidden = proto.value === 'icmp'; };
    field('device',tr('Interface masuk','Ingress interface'),devices);
    field('out',tr('Interface keluar','Egress interface'),[['',tr('Gateway lokal','Local gateway')],...devices],true);
    note('Z = rule zona, P = kebijakan zona, # = ID rule. Hasil bukan keputusan final. NAT, urutan hook, state, batas trafik, daftar blokir, IPS, proteksi akses dan rule eksternal dapat mengubah hasil. Periksa Live Log dan counter.',
      'Z = zone rule, P = zone policy, # = rule ID. Matches are estimates. NAT, hook order, state, limits, blocklists, IPS, access protection and external rules may change the outcome. Check Live Log and counters.');
  } else if (page === 'log') {
    field('unit',tr('Layanan','Service'),unitChoices.slice(0,2));
    field('lines',tr('Baris terbaru','Recent lines'),['25','50','100'].map(n=>[n,n]));
    field('filter',tr('Filter teks (opsional)','Text filter (optional)'),null,true);
    note('Filter diterapkan pada baris terbaru sejak boot. Jangan bagikan log mentah.','Filters apply to recent lines from this boot. Do not share raw logs.');
  } else if (page === 'rules') {
    note('Ruleset nftables aktif dan counter yang tersedia, tanpa isi set. Hanya baca, maksimal 64 KiB.','Active nftables rules and available hit counters, excluding set elements. Read-only, up to 64 KiB.');
  } else if (page === 'health') {
    note('Cek gateway, DNS example.org, TCP 443 ke Cloudflare, disk, RAM, waktu dan layanan. Unduh laporan menjalankan cek baru dan hanya menyertakan versi, waktu UTC dan status pemeriksaan.',
      'Checks the gateway, example.org DNS, Cloudflare TCP 443, disk, RAM, time and services. Downloading a report runs fresh checks and includes only version, UTC time and check results.');
  } else if (page === 'services') {
    note('Restart dapat memutus akses atau trafik. Restart daemon juga memulai ulang panel dan modul terkelola. Siapkan akses konsol.',
      'Restarting may interrupt access or traffic. Restarting the daemon also restarts the panel and managed modules. Keep console access available.');
  }

  function clear() {
    output.hidden = details.hidden = true;
    output.textContent = outcome.textContent = '';
    table.replaceChildren();
  }
  function checks(data, usage) {
    const row = el('tr','');
    for (const name of [tr('Pemeriksaan','Check'),tr('Status','Status'),tr('Tindakan','Action')]) row.append(el('th',name));
    table.append(row);
    for (const [key,title] of Object.entries(names)) {
      const value = data[key];
      if (!value) continue;
      const item = el('tr',''), cell = el('td','');
      const percent = Number.isInteger(usage?.[key]) ? ' · ' + usage[key] + '%' : '';
      const stateCell = el('td',''), badge = el('span',(states[value] || states.unknown) + percent);
      badge.className = 'badge ' + (value === 'ok' ? 'active' : value === 'off' ? 'off' : 'planned');
      stateCell.append(badge);
      item.append(el('td',title),stateCell,cell);
      if (page === 'services' && units[key] && value !== 'off' && value !== 'unsupported') {
        const restart = action(tr('Mulai ulang','Restart'),()=>perform({tool:'restart',unit:key}),true);
        restart.disabled = !!(state.pending || state.deadline || state.paused);
        cell.append(restart);
      } else if (!['off','ok'].includes(value)) {
        cell.textContent = hints[key] || tr('Periksa status dan log layanan.','Check service status and logs.');
      }
      table.append(item);
    }
    details.hidden = false;
  }
  async function perform(q) {
    if (!panel.contains(form)) return;
    clear();
    outcome.textContent = tr('Memeriksa…','Checking…');
    for (const b of form.elements) b.disabled = true;
    try {
      const r = q.tool === 'restart'
        ? await secure('diagnostic',q,tr('Mulai ulang ','Restart ') + units[q.unit] + '?',false,true)
        : await api('diagnostic',q);
      if (!panel.contains(form)) return;
      outcome.textContent = states[r.status] || states.unknown;
      if (r.status === 'ok' && q.tool === 'restart') {
        outcome.textContent = tr('Permintaan diterima. Periksa kembali status layanan.','Request accepted. Check service status again.');
      } else if (q.tool === 'report' && r.status === 'ok') {
        const link = el('a','');
        link.href = URL.createObjectURL(new Blob([r.text],{type:'text/plain'}));
        link.download = 'firewall404-diagnostics.txt';
        link.click();
        setTimeout(()=>URL.revokeObjectURL(link.href),1000);
      } else {
        if (r.checks) {
          checks(r.checks, r.usage);
          outcome.textContent = tr('Pemeriksaan selesai','Checks completed');
        }
        if (r.text) { output.textContent = r.text; output.hidden = false; }
      }
    } catch (err) {
      outcome.textContent = err.message;
    } finally {
      for (const b of form.elements) b.disabled = b.parentElement.hidden;
    }
  }
  const submit = el('button',page === 'health' ? tr('Periksa sekarang','Run health check') :
    page === 'services' ? tr('Periksa status','Check status') : tr('Jalankan','Run'));
  submit.className = 'primary';
  buttons.className = 'actions';
  buttons.append(submit);
  if (page === 'health') buttons.append(action(tr('Unduh laporan','Download report'),()=>perform({tool:'report'})));
  inputs.className = 'diagFields';
  form.append(inputs, buttons);
  form.onsubmit = run(async () => {
    const q = fields(form);
    q.tool ??= page;
    if (q.lines) q.lines = Number(q.lines);
    await perform(q);
  });
  outcome.setAttribute('role','status');
  output.tabIndex = 0;
  details.className = 'diagChecks';
  details.append(table);
  panel.append(form,outcome,details,output);
  clear();
}
