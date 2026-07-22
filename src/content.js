/*
 * Shadow AI Forensics — Browser Extension — content.js
 *
 * Observes generative-AI web UIs and, AT THE MOMENT A PROMPT IS SUBMITTED,
 * classifies the prompt locally (dlp.js) and emits a PRIVACY-PRESERVING
 * event record: prompt hash, length, sensitive category, secret fingerprints
 * (SHA-256), risk score. The raw prompt text NEVER leaves this script.
 *
 * Design note (§10.3): scanning happens on *submit*, not on paste, so a
 * credential that was typed/pasted but deleted before sending is NOT counted
 * as an exposure — only a credential present at submission is "confirmed".
 */
(function () {
  'use strict';

  const P = window.ShadowPlatforms;
  const DLP = window.ShadowDLP;
  if (!P || !DLP) return;

  let config = { officeStart: 9, officeEnd: 18, policyOverrides: {} };
  let platform = null;
  let attachmentCount = 0;

  // ---------- helpers ------------------------------------------------------
  async function sha256Hex(str) {
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
    return [...new Uint8Array(buf)].map((x) => x.toString(16).padStart(2, '0')).join('');
  }

  function isEditable(el) {
    if (!el) return false;
    const tag = el.tagName;
    return tag === 'TEXTAREA' || tag === 'INPUT' || el.isContentEditable;
  }

  function readText(el) {
    if (!el) return '';
    if (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT') return el.value || '';
    return el.innerText || el.textContent || '';
  }

  function findComposer() {
    if (!platform) return null;
    // prefer a composer that currently holds text
    for (const sel of platform.selectors.input) {
      const el = document.querySelector(sel);
      if (el && readText(el).trim()) return el;
    }
    for (const sel of platform.selectors.input) {
      const el = document.querySelector(sel);
      if (el) return el;
    }
    if (isEditable(document.activeElement)) return document.activeElement;
    return null;
  }

  function offHoursNow() {
    const d = new Date();
    const day = d.getDay(); // 0 Sun .. 6 Sat
    if (day === 0 || day === 6) return true;
    const h = d.getHours();
    return h < config.officeStart || h >= config.officeEnd;
  }

  function classificationOf(policy) {
    return policy === 'unauthorized' ? 'shadow_ai'
         : policy === 'approved' ? 'approved_ai' : 'normal';
  }

  // ---------- submit handling ---------------------------------------------
  let lastSig = '';
  let lastTs = 0;
  function passGuard(text) {
    // debounce click + Enter firing for the same submission
    const sig = text.length + '|' + text.slice(0, 64);
    const now = Date.now();
    if (sig === lastSig && now - lastTs < 1500) return false;
    lastSig = sig; lastTs = now;
    return true;
  }

  async function handleSubmit(rawText) {
    if (!platform) return;
    const text = rawText != null ? rawText : readText(findComposer());
    if (!text || !text.trim()) return;
    if (!passGuard(text)) return;

    const analysis = DLP.analyze(text);
    const offHours = offHoursNow();
    const fileAttachment = attachmentCount > 0;
    const risk = DLP.score({
      policy: platform.policy,
      primaryCategory: analysis.primaryCategory,
      secretCount: analysis.secretCount,
      submitted: true,
      fileAttachment: fileAttachment,
      offHours: offHours
    });

    // fingerprint each secret, then DISCARD the raw value
    const secrets = [];
    for (const s of analysis.secrets) {
      secrets.push({
        type: s.type,
        detector: s.detector,
        is_test_credential: s.isTest,
        entropy: s.entropy,
        fingerprint: 'sha256:' + (await sha256Hex(s.value))
      });
    }

    const record = {
      schema_version: '1.0',
      event_type: 'prompt_submission',
      timestamp: new Date().toISOString(),
      platform: platform.name,
      provider: platform.provider,
      domain: platform.domain,
      host: location.hostname,
      policy_status: platform.policy,
      classification: classificationOf(platform.policy),
      prompt_submitted: true,
      prompt_length: analysis.length,
      prompt_hash: 'sha256:' + (await sha256Hex(text)),
      sensitive_category: analysis.primaryCategory,
      sensitive_categories: analysis.categories,
      secret_count: analysis.secretCount,
      secrets: secrets,
      file_attachment: fileAttachment,
      attachment_count: attachmentCount,
      off_hours: offHours,
      risk_score: risk.total,
      risk_level: risk.level,
      risk_breakdown: risk.breakdown,
      user_agent: navigator.userAgent
      // NOTE: raw prompt text and raw secret values are intentionally ABSENT.
    };

    attachmentCount = 0; // reset after a submission
    try { chrome.runtime.sendMessage({ type: 'PROMPT_EVENT', record }); } catch (e) { /* SW asleep */ }
  }

  // ---------- DOM event listeners (capture phase = fires before the app) ---
  function onKeydown(e) {
    if (e.key !== 'Enter' || e.shiftKey || e.isComposing || e.ctrlKey || e.metaKey || e.altKey) return;
    if (!isEditable(e.target)) return;
    handleSubmit(readText(e.target)); // read now, before the composer is cleared
  }

  function onClick(e) {
    if (!platform) return;
    let btn = null;
    try { btn = e.target.closest(platform.selectors.send.join(',')); } catch (_) { /* bad selector */ }
    if (btn) handleSubmit(null);
  }

  function onFileChange(e) {
    const t = e.target;
    if (t && t.tagName === 'INPUT' && t.type === 'file' && t.files && t.files.length) {
      attachmentCount += t.files.length;
    }
  }
  function onDrop(e) {
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) {
      attachmentCount += e.dataTransfer.files.length;
    }
  }
  function onPaste(e) {
    const files = e.clipboardData && e.clipboardData.files;
    if (files && files.length) attachmentCount += files.length;
  }

  // ---------- session event (fires once per page load) ---------------------
  function emitSession() {
    const record = {
      schema_version: '1.0',
      event_type: 'ai_session',
      timestamp: new Date().toISOString(),
      platform: platform.name,
      provider: platform.provider,
      domain: platform.domain,
      host: location.hostname,
      policy_status: platform.policy,
      classification: classificationOf(platform.policy)
    };
    try { chrome.runtime.sendMessage({ type: 'SESSION_EVENT', record }); } catch (e) { /* SW asleep */ }
  }

  // ---------- init ---------------------------------------------------------
  function start() {
    platform = P.resolve(location.hostname, config.policyOverrides);
    if (!platform) return; // not an AI site we track
    document.addEventListener('keydown', onKeydown, true);
    document.addEventListener('click', onClick, true);
    document.addEventListener('change', onFileChange, true);
    document.addEventListener('drop', onDrop, true);
    document.addEventListener('paste', onPaste, true);
    emitSession();
  }

  try {
    chrome.storage.local.get('config', (res) => {
      if (res && res.config) config = Object.assign(config, res.config);
      start();
    });
  } catch (e) {
    start();
  }
})();
