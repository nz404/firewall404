'use strict';

const linuxForm = $('linuxForm');
let linuxChains = [], linuxRows = [], linuxPage = 0;
const pageSize = 50;
const chainName = (c) => [c.backend, c.family, c.table, c.name].join(' / ');

function linuxText(row) {
  if (row.raw) return row.raw;
  const parts = (row.expr || []).map((entry) => {
    if (!entry || Object.keys(entry).length !== 1) return JSON.stringify(entry);
    if (entry.counter) return '';
    if (entry.match) {
      const { left, right, op } = entry.match;
      if (!left || right == null) return JSON.stringify(entry);
      const p = left?.payload;
      const key = p?.protocol ? p.protocol + ' ' + p.field : left?.meta?.key || JSON.stringify(left);
      const value = right?.prefix ? right.prefix.addr + '/' + right.prefix.len
        : typeof right === 'object' ? JSON.stringify(right) : right;
      return [key, op === '==' ? '' : op, value].filter((x) => x !== '').join(' ');
    }
    const [action, data] = Object.entries(entry)[0];
    if (data == null) return action.toUpperCase();
    if (data.target) return action.toUpperCase() + ' ' + data.target;
    if (data.addr && typeof data.addr === 'string') {
      const addr = data.addr.includes(':') ? '[' + data.addr + ']' : data.addr;
      return action.toUpperCase() + ' ' + addr + (data.port ? ':' + data.port : '');
    }
    return action + ' ' + JSON.stringify(data);
  });
  return parts.filter(Boolean).join(' · ') || 'counter';
}

async function refreshLinux() {
  linuxForm.hidden = true;
  $('linuxList').replaceChildren();
  $('linuxStats').textContent = tr('Membaca rule Linux…', 'Reading Linux rules…');
  $('linuxPager').hidden = true;
  $('linuxWarning').hidden = true;
  linuxChains = [];
  let data;
  try {
    data = await api('live');
  } catch (error) {
    $('linuxStats').textContent = tr('Tidak dapat membaca rule Linux', 'Unable to read Linux rules');
    throw error;
  }
  linuxChains = data.chains;
  if (data.warnings.length) {
    $('linuxWarning').textContent = tr('Gagal dibaca', 'Could not read') + ' · ' + data.warnings.join(', ');
    $('linuxWarning').hidden = false;
  }
  const menu = $('linuxChain'), selected = menu.value;
  menu.replaceChildren(new Option(tr('Semua chain', 'All chains'), ''));
  for (const c of linuxChains) {
    const name = chainName(c);
    menu.add(new Option(name + ' (' + c.rules.length + ')', name));
  }
  menu.value = selected;
  if (menu.selectedIndex < 0) menu.selectedIndex = 0;
  filterLinux(false);
}

function filterLinux(reset = true) {
  linuxForm.hidden = true;
  const chain = $('linuxChain').value;
  const query = $('linuxSearch').value.trim().toLowerCase();
  linuxRows = [];
  for (const c of linuxChains) {
    const name = chainName(c);
    if (chain && name !== chain) continue;
    for (const row of c.rules) {
      const text = linuxText(row);
      if (!query || [name, text, row.comment].join(' ').toLowerCase().includes(query))
        linuxRows.push({ c, row, text });
    }
    if (!c.rules.length && !query) linuxRows.push({ c });
  }
  if (reset) linuxPage = 0;
  drawLinux();
}

function drawLinux() {
  const list = $('linuxList');
  list.replaceChildren();
  const pages = Math.max(1, Math.ceil(linuxRows.length / pageSize));
  linuxPage = Math.min(linuxPage, pages - 1);
  $('linuxStats').textContent = linuxRows.filter((x) => x.row).length + tr(' rule', ' rules') +
    ' · ' + tr('Halaman', 'Page') + ' ' + (linuxPage + 1) + ' / ' + pages;
  $('linuxPager').hidden = pages <= 1;
  $('linuxPrev').disabled = linuxPage === 0;
  $('linuxNext').disabled = linuxPage + 1 === pages;
  if (!linuxRows.length) list.append(el('p', tr('Tidak ada rule yang cocok', 'No matching rules')));
  let previous;
  for (const { c, row, text } of linuxRows.slice(linuxPage * pageSize, (linuxPage + 1) * pageSize)) {
    if (previous !== c) {
      const title = el('div', '');
      title.className = 'chainTitle';
      const info = [c.hook, c.priority == null ? '' : 'priority ' + c.priority,
        c.policy && c.policy !== '-' ? 'policy ' + c.policy.toUpperCase() : ''].filter(Boolean);
      title.append(el('strong', chainName(c)), el('small', info.join(' · ')));
      list.append(title);
      previous = c;
    }
    if (!row) {
      list.append(el('p', tr('Chain kosong', 'Empty chain')));
      continue;
    }
    const line = el('div', ''), body = el('div', '');
    line.className = 'linuxRow';
    body.append(el('code', text));
    if (row.comment) body.append(el('small', row.comment));
    const stats = [row.handle && 'handle ' + row.handle,
      row.packets != null && row.packets + tr(' paket', ' packets'),
      row.bytes != null && row.bytes + ' B'].filter(Boolean);
    body.append(el('small', stats.join(' · ')));
    if (row.expr) {
      const detail = el('details', '');
      detail.append(el('summary', tr('Ekspresi kernel', 'Kernel expressions')),
        el('pre', JSON.stringify(row.expr, null, 2)));
      body.append(detail);
    }
    line.append(el('strong', '#' + row.number), body);
    if (row.edit) {
      const button = action(tr('Ubah', 'Edit'), () => editLinux(c, row, text));
      button.disabled = !!state.pending;
      line.append(button);
    } else line.append(el('small', tr('Hanya baca', 'Read only')));
    list.append(line);
  }
}

function editLinux(c, row, text) {
  const edit = row.edit;
  const controls = linuxForm.elements;
  $('linuxTitle').textContent = chainName(c) + ' · #' + row.number + ' · handle ' + row.handle;
  $('linuxOriginal').textContent = text;
  for (const key of ['port', 'action', 'addr', 'targetPort']) {
    const input = controls[key];
    input.disabled = key === 'action' ? !['accept', 'drop'].includes(edit.action) : !(key in edit);
    input.parentElement.hidden = input.disabled;
    if (!input.disabled) input.value = edit[key];
  }
  linuxForm.hidden = false;
  linuxForm.scrollIntoView({ block: 'center' });
  controls.port.focus({ preventScroll: true });
  linuxForm.onsubmit = run(async () => {
    const next = { ...edit, ...fields(linuxForm) };
    next.port = Number(next.port);
    if (next.targetPort) next.targetPort = Number(next.targetPort);
    const changes = Object.keys(next).filter((key) => next[key] !== edit[key])
      .map((key) => edit[key] + ' → ' + next[key]);
    if (!changes.length) throw Error(tr('Rule belum berubah', 'Rule is unchanged'));
    const title = tr('Ubah rule Linux', 'Edit Linux rule') + ' #' + row.number + ' · ' + changes.join(', ');
    await secure('live', { revision: state.revision, edit: next }, title);
    linuxForm.hidden = true;
    await load();
    $('pending').scrollIntoView({ block: 'start' });
  });
}

$('linuxBtn').onclick = run(async () => {
  navigate(false, true);
  await load();
});
$('linuxRefresh').onclick = run(load);
$('linuxChain').onchange = $('linuxSearch').oninput = () => filterLinux();
$('linuxClose').onclick = () => { linuxForm.hidden = true; };
for (const [id, step] of [['linuxPrev', -1], ['linuxNext', 1]]) {
  $(id).onclick = () => {
    linuxForm.hidden = true;
    linuxPage += step;
    drawLinux();
    $('linuxStats').scrollIntoView({ block: 'center' });
  };
}
