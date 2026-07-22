/*
 * Shadow AI Forensics — Browser Extension — background.js (MV3 service worker)
 *
 * Receives privacy-preserving event records from content scripts, timestamps
 * and stores them (chrome.storage.local), maintains the toolbar badge, and
 * OPTIONALLY forwards them to a local Phase-1 evidence collector so they can be
 * merged into raw_evidence/browser/ of the forensic dataset (design doc §9.5).
 */
'use strict';

const MAX_EVENTS = 2000;
const DEFAULT_CONFIG = {
  officeStart: 9,
  officeEnd: 18,
  policyOverrides: {},
  forwarding: false,
  collectorUrl: 'http://127.0.0.1:8787/api/browser-events'
};

async function getConfig() {
  const { config } = await chrome.storage.local.get('config');
  return Object.assign({}, DEFAULT_CONFIG, config || {});
}

async function getEvents() {
  const { events } = await chrome.storage.local.get('events');
  return events || [];
}

async function saveEvent(record) {
  const events = await getEvents();
  events.push(record);
  if (events.length > MAX_EVENTS) events.splice(0, events.length - MAX_EVENTS);
  await chrome.storage.local.set({ events });
  updateBadge(events);
}

function updateBadge(events) {
  const risky = events.filter((e) =>
    e.event_type === 'prompt_submission' &&
    (e.risk_level === 'High' || e.risk_level === 'Critical')
  ).length;
  chrome.action.setBadgeBackgroundColor({ color: '#c0392b' });
  chrome.action.setBadgeText({ text: risky ? String(risky) : '' });
}

async function forward(record) {
  const cfg = await getConfig();
  if (!cfg.forwarding || !cfg.collectorUrl) return;
  try {
    await fetch(cfg.collectorUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(record)
    });
    await chrome.storage.local.set({ lastForward: { ok: true, ts: Date.now() } });
  } catch (e) {
    await chrome.storage.local.set({ lastForward: { ok: false, ts: Date.now(), error: String(e) } });
  }
}

function safeHost(url) {
  try { return new URL(url).hostname; } catch (e) { return ''; }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || !msg.type) return;

  if (msg.type === 'PROMPT_EVENT' || msg.type === 'SESSION_EVENT') {
    const record = msg.record || {};
    record.tab_host = sender && sender.tab ? safeHost(sender.tab.url) : record.host;
    record.received_at = new Date().toISOString();
    saveEvent(record).then(() => forward(record));
    return; // fire-and-forget
  }

  if (msg.type === 'GET_EVENTS') { getEvents().then(sendResponse); return true; }

  if (msg.type === 'CLEAR_EVENTS') {
    chrome.storage.local.set({ events: [] }).then(() => {
      updateBadge([]);
      sendResponse({ ok: true });
    });
    return true;
  }

  if (msg.type === 'GET_CONFIG') { getConfig().then(sendResponse); return true; }

  if (msg.type === 'SET_CONFIG') {
    chrome.storage.local.set({ config: msg.config }).then(() => sendResponse({ ok: true }));
    return true;
  }
});

chrome.runtime.onInstalled.addListener(async () => {
  const cfg = await getConfig();
  await chrome.storage.local.set({ config: cfg });
  updateBadge(await getEvents());
});
