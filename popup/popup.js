/*
 * Shadow AI Forensics — Browser Extension — popup.js
 * Dashboard: view captured events, export (JSON / CSV), configure, clear.
 */
'use strict';

const $ = (id) => document.getElementById(id);

function send(msg) {
  return new Promise((resolve) => chrome.runtime.sendMessage(msg, resolve));
}

function fmtTime(iso) {
  try { return new Date(iso).toLocaleString(); } catch (e) { return iso || ''; }
}

function render(events) {
  const prompts = events.filter((e) => e.event_type === 'prompt_submission');
  const rows = $('rows');
  rows.innerHTML = '';

  // summary
  const critical = prompts.filter((e) => e.risk_level === 'Critical').length;
  const shadow = prompts.filter((e) => e.classification === 'shadow_ai').length;
  const secrets = prompts.reduce((a, e) => a + (e.secret_count || 0), 0);
  $('summary').innerHTML =
    `<b>${prompts.length}</b> prompts · <b>${shadow}</b> shadow-AI · ` +
    `<b>${critical}</b> critical · <b>${secrets}</b> secrets`;

  $('empty').hidden = prompts.length > 0;

  // newest first
  prompts.slice().reverse().forEach((e) => {
    const tr = document.createElement('tr');
    const cats = (e.sensitive_categories || []).join(', ') || '—';
    const secretTxt = e.secret_count
      ? `${e.secret_count}${e.secrets && e.secrets.some((s) => s.is_test_credential) ? ' (test)' : ''}`
      : '0';
    tr.innerHTML =
      `<td>${fmtTime(e.timestamp)}</td>` +
      `<td>${e.platform || ''}</td>` +
      `<td><span class="pill ${e.classification}">${e.policy_status || ''}</span></td>` +
      `<td>${cats}</td>` +
      `<td>${secretTxt}</td>` +
      `<td>${e.prompt_length ?? ''}</td>` +
      `<td><span class="badge ${e.risk_level}">${e.risk_level || ''} ${e.risk_score ?? ''}</span></td>`;
    rows.appendChild(tr);
  });
}

function download(name, text, mime) {
  const blob = new Blob([text], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function toCsv(events) {
  const cols = ['timestamp', 'event_type', 'platform', 'provider', 'domain',
    'policy_status', 'classification', 'prompt_submitted', 'prompt_length',
    'prompt_hash', 'sensitive_category', 'secret_count', 'file_attachment',
    'off_hours', 'risk_score', 'risk_level'];
  const esc = (v) => {
    const s = v == null ? '' : String(v);
    return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  };
  const lines = [cols.join(',')];
  for (const e of events) lines.push(cols.map((c) => esc(e[c])).join(','));
  return lines.join('\n');
}

async function load() {
  const events = await send({ type: 'GET_EVENTS' });
  render(events || []);
  return events || [];
}

async function loadSettings() {
  const cfg = await send({ type: 'GET_CONFIG' });
  $('forwarding').checked = !!cfg.forwarding;
  $('collectorUrl').value = cfg.collectorUrl || '';
  $('officeStart').value = cfg.officeStart ?? 9;
  $('officeEnd').value = cfg.officeEnd ?? 18;
  const { lastForward } = await chrome.storage.local.get('lastForward');
  if (lastForward) {
    $('forwardStatus').textContent = 'Last forward: ' +
      (lastForward.ok ? 'OK' : 'FAILED — ' + (lastForward.error || '')) +
      ' @ ' + new Date(lastForward.ts).toLocaleTimeString();
  }
}

document.addEventListener('DOMContentLoaded', async () => {
  await load();

  $('refresh').addEventListener('click', load);

  $('exportJson').addEventListener('click', async () => {
    const events = await load();
    download('shadow_ai_browser_events.json', JSON.stringify(events, null, 2), 'application/json');
  });

  $('exportCsv').addEventListener('click', async () => {
    const events = await load();
    download('shadow_ai_browser_events.csv', toCsv(events), 'text/csv');
  });

  $('clear').addEventListener('click', async () => {
    await send({ type: 'CLEAR_EVENTS' });
    await load();
  });

  $('settingsBtn').addEventListener('click', async () => {
    const s = $('settings');
    s.hidden = !s.hidden;
    if (!s.hidden) await loadSettings();
  });

  $('saveSettings').addEventListener('click', async () => {
    const cfg = await send({ type: 'GET_CONFIG' });
    cfg.forwarding = $('forwarding').checked;
    cfg.collectorUrl = $('collectorUrl').value.trim();
    cfg.officeStart = parseInt($('officeStart').value, 10) || 0;
    cfg.officeEnd = parseInt($('officeEnd').value, 10) || 0;
    await send({ type: 'SET_CONFIG', config: cfg });
    $('forwardStatus').textContent = 'Settings saved.';
  });
});
