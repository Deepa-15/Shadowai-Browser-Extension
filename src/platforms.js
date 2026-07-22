/*
 * Shadow AI Forensics — Project P8 (ISFCR Lab, PES University)
 * Browser Extension — platforms.js
 *
 * AI-service intelligence list (design doc §4.1) + per-platform DOM hints.
 * Runs in the content-script isolated world and exposes: window.ShadowPlatforms
 *
 * Policy classification (approved vs. unauthorized / Shadow AI, design doc §4.2)
 * is an ENTERPRISE decision. The defaults below follow the Phase-3 policy table
 * and can be overridden at runtime from the popup
 * (chrome.storage.local -> config.policyOverrides, keyed by domain).
 */
(function () {
  'use strict';

  // registrable host suffix -> platform descriptor
  const TABLE = {
    'chatgpt.com':           { name: 'ChatGPT',    provider: 'OpenAI',     policy: 'unauthorized' },
    'chat.openai.com':       { name: 'ChatGPT',    provider: 'OpenAI',     policy: 'unauthorized' },
    'claude.ai':             { name: 'Claude',     provider: 'Anthropic',  policy: 'unauthorized' },
    'gemini.google.com':     { name: 'Gemini',     provider: 'Google',     policy: 'approved'     },
    'perplexity.ai':         { name: 'Perplexity', provider: 'Perplexity', policy: 'unauthorized' },
    'copilot.microsoft.com': { name: 'Copilot',    provider: 'Microsoft',  policy: 'approved'     },
    'chat.deepseek.com':     { name: 'DeepSeek',   provider: 'DeepSeek',   policy: 'unauthorized' }
  };

  // Per-platform selectors. Arrays are tried in order; first match wins.
  // These UIs change frequently, so several candidates + generic fallbacks are kept.
  const SELECTORS = {
    ChatGPT: {
      input: ['#prompt-textarea', 'textarea[data-id]', 'div.ProseMirror[contenteditable="true"]'],
      send:  ['button[data-testid="send-button"]', '#composer-submit-button', 'button[aria-label*="send" i]'],
      file:  ['input[type="file"]']
    },
    Claude: {
      input: ['div[contenteditable="true"].ProseMirror', 'div[contenteditable="true"]'],
      send:  ['button[aria-label*="send message" i]', 'button[aria-label*="send" i]'],
      file:  ['input[type="file"]']
    },
    Gemini: {
      input: ['div.ql-editor[contenteditable="true"]', 'rich-textarea .ql-editor', 'div[contenteditable="true"]'],
      send:  ['button[aria-label*="send" i]', 'button.send-button'],
      file:  ['input[type="file"]']
    },
    Perplexity: {
      input: ['textarea[placeholder]', 'div[contenteditable="true"]', 'textarea'],
      send:  ['button[aria-label*="submit" i]', 'button[data-testid*="submit" i]', 'button[type="submit"]'],
      file:  ['input[type="file"]']
    },
    Copilot: {
      input: ['textarea#userInput', 'textarea[aria-label]', 'div[contenteditable="true"]', 'textarea'],
      send:  ['button[aria-label*="submit" i]', 'button[title*="submit" i]', 'button[aria-label*="send" i]'],
      file:  ['input[type="file"]']
    },
    DeepSeek: {
      input: ['textarea#chat-input', 'textarea', 'div[contenteditable="true"]'],
      send:  ['div[role="button"][aria-disabled]', 'button[type="submit"]', 'button[aria-label*="send" i]'],
      file:  ['input[type="file"]']
    }
  };

  // Generic fallbacks appended after every platform-specific list.
  const GENERIC = {
    input: ['div[contenteditable="true"]', 'textarea'],
    send:  ['button[data-testid*="send" i]', 'button[aria-label*="send" i]',
            'button[aria-label*="submit" i]', 'button[type="submit"]'],
    file:  ['input[type="file"]']
  };

  function resolve(hostname, overrides) {
    hostname = (hostname || '').toLowerCase();
    let key = null;
    if (TABLE[hostname]) {
      key = hostname;
    } else {
      for (const k of Object.keys(TABLE)) {
        if (hostname === k || hostname.endsWith('.' + k)) { key = k; break; }
      }
    }
    if (!key) return null;

    const base = TABLE[key];
    const policy = (overrides && overrides[key]) || base.policy;
    const sel = SELECTORS[base.name] || GENERIC;
    return {
      domain: key,
      name: base.name,
      provider: base.provider,
      policy: policy, // 'approved' | 'unauthorized' | 'normal'
      selectors: {
        input: sel.input.concat(GENERIC.input),
        send:  sel.send.concat(GENERIC.send),
        file:  sel.file.concat(GENERIC.file)
      }
    };
  }

  window.ShadowPlatforms = { TABLE, resolve };
})();
