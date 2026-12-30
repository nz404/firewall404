'use strict';

function archiveDiff(before, after) {
  const lines = [];
  function walk(path, a, b) {
    if (a === b || path === 'zones.geoip.data') return;
    if (path === 'zones.geoip') {
      if (a) a = {...a, data: undefined};
      if (b) b = {...b, data: undefined};
    }
    if (a && b && typeof a === 'object' && typeof b === 'object') {
      for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) {
        if (path === 'network' && ['client', 'proof', 'override'].includes(k)) continue;
        walk(path ? path + '.' + k : k, a[k], b[k]);
      }
      return;
    }
    if (a !== undefined) lines.push('- ' + path + ' = ' + JSON.stringify(a));
    if (b !== undefined) lines.push('+ ' + path + ' = ' + JSON.stringify(b));
  }
  walk('', before, after);
  return lines.join('\n') || tr('Tidak ada perbedaan', 'No differences');
}

async function reviewArchive(data) {
  if (!Array.isArray(data?.rules)) throw Error(tr('Backup tidak valid', 'Invalid backup'));
  const body = { version: data.version, rules: data.rules, aliases: data.aliases, zones: data.zones };
  if (data.version === 6) Object.assign(body, { backend: data.backend, policy: data.policy });
  if (data.network) {
    const override = confirm(tr('Izinkan perubahan objek eksternal saat restore? Pilih Batal untuk tetap hanya baca. Koneksi bisa terputus.',
      'Allow changes to external network objects during restore? This may disconnect you. Cancel keeps them read-only.'));
    body.network = { steps: data.network.steps, allow: data.network.allow, replace: true, override };
  }
  await reviewChange('restore/preview', 'restore', body, tr('Pulihkan konfigurasi', 'Restore configuration'));
  $('historyPanel').open = false;
}

async function refreshHistory() {
  const {entries, plan, files, failed} = await api('history');
  if (!admin() || !$('historyPanel').open) return;
  for (const id of ['historyFrom', 'historyTo']) {
    $(id).replaceChildren(...entries.map(row => new Option(
      '#' + row.id + ' · ' + row.at + ' UTC · ' + row.actor + ' · ' + row.operation, row.id)));
    $(id).disabled = entries.length === 0;
  }
  if (entries.length > 1) $('historyTo').selectedIndex = 1;
  $('compareHistory').disabled = entries.length < 2;
  $('previewHistory').disabled = entries.length === 0;
  $('historyDiff').hidden = true;
  $('ageRecipient').value = plan.recipient;
  $('backupHour').value = plan.hour;
  $('backupEnabled').checked = plan.enabled;
  $('runBackup').disabled = !plan.recipient;
  $('backupFiles').replaceChildren(...files.map(name => new Option(name, name)));
  $('downloadAge').disabled = !files.length;
  $('backupStatus').textContent = failed ? tr('Backup gagal. Periksa log server.', 'Backup failed. Check server logs.') :
    tr('Backup terjadwal terakhir', 'Last scheduled backup') + ' · ' + (plan.last || '—');
}

$('historyPanel').ontoggle = run(async () => {
  $('historyDiff').textContent = '';
  if ($('historyPanel').open) await refreshHistory();
});
for (const id of ['historyFrom', 'historyTo']) $(id).onchange = () => { $('historyDiff').hidden = true; };
const historyEntry = id => api('history/read', {id: Number($(id).value)});
$('compareHistory').onclick = run(async () => {
  const [from, to] = await Promise.all([historyEntry('historyFrom'), historyEntry('historyTo')]);
  if (from.zones?.geoip || to.zones?.geoip) $('geoCredit').hidden = false;
  $('historyDiff').textContent = archiveDiff(from, to);
  $('historyDiff').hidden = false;
});
$('previewHistory').onclick = run(async () => reviewArchive(await historyEntry('historyTo')));
$('backupPlan').onsubmit = run(async () => {
  await secure('backups/schedule', {
    enabled: $('backupEnabled').checked, recipient: $('ageRecipient').value.trim(), hour: Number($('backupHour').value),
  }, tr('Simpan jadwal'));
  await refreshHistory();
});
$('runBackup').onclick = run(async () => {
  await secure('backups/run', {}, tr('Backup sekarang'));
  await refreshHistory();
});
$('downloadAge').onclick = run(async () => {
  const name = $('backupFiles').value;
  const {file} = await api('backups/download', {name});
  const link = el('a', '');
  link.href = URL.createObjectURL(new Blob([Uint8Array.from(atob(file), c => c.charCodeAt(0))]));
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 5000);
});
