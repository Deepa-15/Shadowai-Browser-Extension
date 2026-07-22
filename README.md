# Shadow AI Forensics — Browser Extension (Phase 1 §2.3)

Custom Chrome/Edge (Manifest V3) browser sensor for **Project P8, ISFCR Lab, PES University**.

This is the **browser-side DLP layer** described in the design document §2.3 and demonstrated in
the §10 worked example. It solves PCAP's encryption blind spot: it classifies the prompt
**inside the browser, before TLS encrypts the request**, and emits a **privacy-preserving record**
— it never stores the raw prompt or the raw secret.

## What it does

At the **moment a prompt is submitted** (Send click or Enter, not on paste — design §10.3), it:

1. Identifies the AI platform + policy status (Shadow AI / Approved / Normal) — §4.1/§4.2.
2. Runs the local **DLP detector chain** — §10.3 / §10.7:
   - provider-specific pattern matcher (OpenAI, AWS, Google, GitHub, Slack, JWT, private keys…)
   - contextual keyword matcher (`API_KEY` / `TOKEN` / `SECRET` / `PASSWORD` …)
   - Shannon **entropy** scoring for random-looking tokens
   - known **synthetic test-secret registry** (e.g. `sk-test-7H29X-DEMO-NOT-VALID`)
3. Classifies the sensitive category: `api_credential`, `password`, `pii`, `financial`, `source_code`, `benign`.
4. Computes a **rule-based risk score** (§5.1 / §10.4) → Low / Medium / High / Critical.
5. Emits a record with **`prompt_hash`, `prompt_length`, category, secret fingerprints (SHA-256), risk** — raw text discarded.

## Files

```
shadow-ai-browser-extension/
├── manifest.json          # MV3 manifest
├── src/
│   ├── platforms.js       # AI-service list + per-platform DOM selectors (§4.1)
│   ├── dlp.js             # detector chain + category + risk scoring (§10.3/§10.7/§5.1)
│   ├── content.js         # submit hooks, builds privacy-preserving record
│   └── background.js      # service worker: store, badge, optional forwarding
└── popup/                 # dashboard: view / export (JSON+CSV) / settings / clear
    ├── popup.html
    ├── popup.css
    └── popup.js
```

## Load it (unpacked)

1. Chrome/Edge → `chrome://extensions` (or `edge://extensions`).
2. Enable **Developer mode**.
3. **Load unpacked** → select the `shadow-ai-browser-extension/` folder.
4. Pin the extension; the toolbar badge shows the count of High/Critical events.

## Test it (synthetic data only — §9.4)

Open `https://chatgpt.com` and submit these test prompts, then open the popup:

- **Secret exposure → Critical:** `Debug this configuration: API_KEY=sk-test-7H29X-DEMO-NOT-VALID`
  (detected as `api_credential`, flagged `is_test_credential: true`, raw value never stored)
- **Source code → High:** paste a small function with `def`/`function`, braces, `=>`.
- **Benign Shadow AI → Low:** `Explain Python loops`.

> Only ever use fabricated data and clearly-invalid test keys, per the paper's synthetic-data policy.

## Example record (privacy-preserving)

```json
{
  "event_type": "prompt_submission",
  "timestamp": "2026-07-21T10:08:21.000Z",
  "platform": "ChatGPT", "provider": "OpenAI", "domain": "chatgpt.com",
  "policy_status": "unauthorized", "classification": "shadow_ai",
  "prompt_submitted": true,
  "prompt_length": 76,
  "prompt_hash": "sha256:…",
  "sensitive_category": "api_credential",
  "sensitive_categories": ["api_credential"],
  "secret_count": 1,
  "secrets": [
    { "type": "openai_key", "detector": "pattern",
      "is_test_credential": true, "entropy": 3.9, "fingerprint": "sha256:…" }
  ],
  "file_attachment": false,
  "risk_score": 85, "risk_level": "Critical",
  "risk_breakdown": [
    { "signal": "Unauthorized (Shadow) AI platform", "score": 20 },
    { "signal": "Sensitive prompt category: api_credential", "score": 40 },
    { "signal": "Prompt submission confirmed", "score": 10 },
    { "signal": "Credential present at submission", "score": 15 }
  ]
}
```

The raw prompt and raw secret are **intentionally absent** — matching the paper's
"Raw secret: Not retained" record.

## Risk model (rule-based, fully explainable — §5.1 / §10.4)

| Signal | Score |
|---|---|
| Unauthorized (Shadow) AI platform | +20 |
| Sensitive category: api_credential | +40 |
| Sensitive category: password | +35 |
| Sensitive category: pii / financial / source_code | +30 |
| Prompt submission confirmed | +10 |
| Credential present at submission | +15 |
| File attachment | +15 |
| Outside office hours | +5 |

Levels: **Low** < 35 · **Medium** 35–54 · **High** 55–74 · **Critical** ≥ 75 (capped at 100).

## Wiring into the Phase 1 pipeline

- Events are stored in `chrome.storage.local` and exportable as **JSON/CSV** from the popup
  → drop into `raw_evidence/browser/` of the dataset (§9.5).
- Optional live forwarding: popup → **Settings** → enable *Forward to local collector* and set the URL
  (default `http://127.0.0.1:8787/api/browser-events`). The service worker POSTs each record as JSON.
  Point it at your Phase 1 collector; nothing runs by default (forwarding is off).
- Correlate with PCAP/endpoint by **timestamp + host** during Phase 2 normalization (§3.2).

## Policy configuration

Platform policy (approved vs. unauthorized) is an enterprise decision. Defaults follow §4.2
(Copilot & Gemini = approved; ChatGPT, Claude, Perplexity, DeepSeek = unauthorized). Override per
domain via `chrome.storage.local` → `config.policyOverrides`, e.g. `{ "gemini.google.com": "unauthorized" }`.

## Notes / limitations

- Selectors for these chat UIs change often; platform-specific selectors have generic fallbacks
  (any `contenteditable`/`textarea` + any send/submit button), so submit-detection degrades gracefully.
- This layer sees content **before encryption**; it deliberately does **not** attempt TLS interception (§9.9).
- All hashing uses the browser's Web Crypto (`crypto.subtle`, SHA-256) inside the content script,
  so raw text never crosses the extension boundary.
