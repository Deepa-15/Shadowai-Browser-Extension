/*
 * Shadow AI Forensics — Browser Extension — dlp.js
 *
 * Local, in-browser Data-Loss-Prevention analyser. Runs entirely inside the
 * content-script isolated world; NO prompt text ever leaves this module — the
 * caller (content.js) fingerprints anything sensitive and discards the raw text.
 *
 * Detector chain (design doc §10.3 + §10.7 "Beyond Regex"):
 *   1. Provider-specific pattern matcher
 *   2. Contextual keyword matcher (API_KEY / TOKEN / SECRET ...)
 *   3. Entropy scoring (randomness of candidate tokens)
 *   4. Known synthetic-test-secret registry (allowlist)
 *   + sensitive-category classification (source code / PII / financial / password)
 *   + rule-based risk scoring (§5.1 / §10.4)
 *
 * Exposes: window.ShadowDLP = { analyze(text), score(ctx), shannon(str) }
 */
(function () {
  'use strict';

  // ---- 1. provider-specific secret patterns -------------------------------
  const SECRET_PATTERNS = [
    { type: 'openai_key',     re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b/g,        detector: 'pattern' },
    { type: 'aws_access_key', re: /\bAKIA[0-9A-Z]{16}\b/g,                       detector: 'pattern' },
    { type: 'google_api_key', re: /\bAIza[0-9A-Za-z_-]{35}\b/g,                  detector: 'pattern' },
    { type: 'github_pat',     re: /\bghp_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b/g, detector: 'pattern' },
    { type: 'slack_token',    re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,           detector: 'pattern' },
    { type: 'jwt',            re: /\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b/g, detector: 'pattern' },
    { type: 'private_key',    re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g, detector: 'pattern' },
    { type: 'bearer_token',   re: /\bBearer\s+[A-Za-z0-9._-]{16,}\b/g,           detector: 'pattern' }
  ];

  // ---- 2. contextual keyword assignment (key = value / key: value) --------
  const KEYWORD_ASSIGN = /\b(api[_-]?key|apikey|secret|token|password|passwd|pwd|access[_-]?key|client[_-]?secret|private[_-]?key)\b\s*[:=]\s*['"]?([^\s'"]{6,})/gi;
  const KEYWORDS = /\b(api[_-]?key|apikey|secret|token|password|passwd|pwd|credential|access[_-]?key|client[_-]?secret|private[_-]?key)\b/i;

  // ---- 4. synthetic / test-credential registry ----------------------------
  const KNOWN_TEST = ['sk-test-7h29x-demo-not-valid', 'test_key_not_valid_7h29x'];
  const TEST_MARKER = /(test|demo|not[_-]?valid|example|placeholder|dummy|fake|sample|xxxx|change[_-]?me)/i;

  function isTestValue(v) {
    if (KNOWN_TEST.includes(v.toLowerCase())) return true;
    return TEST_MARKER.test(v);
  }

  // ---- 3. Shannon entropy -------------------------------------------------
  function shannon(s) {
    if (!s) return 0;
    const freq = {};
    for (const ch of s) freq[ch] = (freq[ch] || 0) + 1;
    let e = 0; const n = s.length;
    for (const k in freq) { const p = freq[k] / n; e -= p * Math.log2(p); }
    return e;
  }

  function looksRandom(tok) {
    if (tok.length < 20) return false;
    const classes = (/[a-z]/.test(tok) ? 1 : 0) + (/[A-Z]/.test(tok) ? 1 : 0) +
                    (/[0-9]/.test(tok) ? 1 : 0) + (/[^A-Za-z0-9]/.test(tok) ? 1 : 0);
    return classes >= 2 && shannon(tok) >= 3.5;
  }

  // ---- sensitive-category heuristics --------------------------------------
  const CODE_SIGNALS = [
    /```/,
    /\b(function|def|class|return|import|from|const|let|var|public|private|static|void|struct)\b/,
    /=>/, /\)\s*\{/, /[{};]\s*$/m, /#include\b/, /console\.log\s*\(/,
    /\bprint\s*\(/, /System\.out/, /<\/?[a-zA-Z][^>]*>/
  ];

  const PII = {
    email:   /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/,
    ssn:     /\b\d{3}-\d{2}-\d{4}\b/,
    aadhaar: /\b\d{4}\s?\d{4}\s?\d{4}\b/,
    phone:   /\b\+?\d[\d\s().-]{8,}\d\b/,
    card:    /\b(?:\d[ -]?){13,16}\b/
  };

  const FIN = {
    currency: /(₹|Rs\.?|INR|USD|EUR|GBP|\$|€|£)\s?\d[\d,]*(?:\.\d+)?/i,
    ifsc:     /\b[A-Z]{4}0[A-Z0-9]{6}\b/,
    iban:     /\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b/,
    keyword:  /\b(salary|account\s*(?:no|number)|invoice|cvv|routing|swift|net\s*pay|ctc)\b/i
  };

  function classifyCategories(text, hasSecret) {
    const cats = [];
    if (hasSecret) cats.push('api_credential');
    if (/\b(password|passwd|pwd)\b\s*[:=]/i.test(text)) cats.push('password');

    for (const k in PII) { if (PII[k].test(text)) { cats.push('pii'); break; } }
    for (const k in FIN) { if (FIN[k].test(text)) { cats.push('financial'); break; } }

    let codeHits = 0;
    for (const re of CODE_SIGNALS) if (re.test(text)) codeHits++;
    if (codeHits >= 2) cats.push('source_code');

    return [...new Set(cats)];
  }

  // precedence for the single "primary" category
  const PRECEDENCE = ['api_credential', 'password', 'pii', 'financial', 'source_code'];
  function primaryOf(cats) {
    for (const p of PRECEDENCE) if (cats.includes(p)) return p;
    return 'benign';
  }

  // ---- main analyser ------------------------------------------------------
  function analyze(text) {
    text = text || '';
    const found = new Map(); // value -> {type, detector, isTest}

    // 1. provider patterns
    for (const p of SECRET_PATTERNS) {
      p.re.lastIndex = 0;
      let m;
      while ((m = p.re.exec(text)) !== null) {
        const v = m[0];
        if (!found.has(v)) found.set(v, { type: p.type, detector: p.detector, isTest: isTestValue(v) });
      }
    }

    // 2. contextual keyword = value
    KEYWORD_ASSIGN.lastIndex = 0;
    let k;
    while ((k = KEYWORD_ASSIGN.exec(text)) !== null) {
      const v = k[2];
      if (v && !found.has(v)) {
        found.set(v, { type: 'keyword_secret', detector: 'keyword_context', isTest: isTestValue(v) });
      }
    }

    // 3. entropy — tokenize on whitespace + common delimiters so that
    //    "API_KEY=sk-..." splits into "sk-..." and dedupes against the value
    //    already captured by the pattern / keyword detectors (avoids double count).
    for (const t of text.split(/[\s"',;=(){}\[\]<>|]+/)) {
      if (t.length >= 20 && !found.has(t) && looksRandom(t)) {
        found.set(t, { type: 'high_entropy_string', detector: 'entropy', isTest: isTestValue(t) });
      }
    }

    const secrets = [];
    for (const [value, meta] of found.entries()) {
      secrets.push({
        value: value, // raw — caller MUST fingerprint & discard
        type: meta.type,
        detector: meta.detector,
        isTest: meta.isTest,
        entropy: +shannon(value).toFixed(2)
      });
    }

    const categories = classifyCategories(text, secrets.length > 0);
    return {
      length: text.length,
      secrets: secrets,
      secretCount: secrets.length,
      categories: categories,
      primaryCategory: primaryOf(categories),
      hasKeywordContext: KEYWORDS.test(text)
    };
  }

  // ---- rule-based risk scoring (design doc §5.1 / §10.4) ------------------
  function score(ctx) {
    // ctx: { policy, primaryCategory, secretCount, submitted, fileAttachment, offHours }
    const b = [];
    if (ctx.policy === 'unauthorized') b.push({ signal: 'Unauthorized (Shadow) AI platform', score: 20 });
    else if (ctx.policy === 'approved') b.push({ signal: 'Approved AI platform', score: 0 });

    const CAT = { api_credential: 40, password: 35, pii: 30, financial: 30, source_code: 30, benign: 0 };
    const cs = CAT[ctx.primaryCategory] || 0;
    if (cs > 0) b.push({ signal: 'Sensitive prompt category: ' + ctx.primaryCategory, score: cs });

    if (ctx.submitted) b.push({ signal: 'Prompt submission confirmed', score: 10 });
    if (ctx.secretCount > 0 && ctx.submitted) b.push({ signal: 'Credential present at submission', score: 15 });
    if (ctx.fileAttachment) b.push({ signal: 'File attachment', score: 15 });
    if (ctx.offHours) b.push({ signal: 'Outside office hours', score: 5 });

    let total = b.reduce((a, x) => a + x.score, 0);
    if (total > 100) total = 100;

    let level = 'Low';
    if (total >= 75) level = 'Critical';
    else if (total >= 55) level = 'High';
    else if (total >= 35) level = 'Medium';

    return { total: total, level: level, breakdown: b };
  }

  window.ShadowDLP = { analyze, score, shannon };
})();
