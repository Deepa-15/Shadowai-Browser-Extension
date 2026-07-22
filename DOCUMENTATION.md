# Shadow AI Forensics — Browser Extension
## Full Documentation (Plain-English Guide)

**Project:** P8 — Shadow AI Forensics, ISFCR Lab, PES University
**This part:** Phase 1, Section 2.3 — the **Browser Extension**
**Status:** ✅ Built and tested (works)

---

## 1. What is this, in one line?

It is a small **Chrome/Edge browser add-on** that watches AI websites (like ChatGPT, Claude,
Gemini) and, **the moment an employee clicks "Send"**, checks what they typed for sensitive
data (passwords, API keys, source code, personal info) — and writes down a **safe summary**
of what happened, **without ever saving the actual text**.

---

## 2. Why do we need it? (The problem it solves)

Our main project detects unauthorized AI usage in a company network. But there is one big blind spot:

- When someone uses ChatGPT, the traffic is **encrypted (HTTPS)**.
- So our network capture (PCAP) can see *"this laptop talked to chatgpt.com"* — but it **cannot
  read what was typed**. The content is scrambled.

The browser is the **only place** where the text is still readable **before** it gets encrypted.
So we put a small program *inside the browser* that reads the prompt **just before it is sent**,
checks it for secrets, and reports a summary. This is the **key innovation** of the whole project
(it is literally called "the key innovation that solves PCAP's encryption blind spot" in the paper).

**In short:** the network sees *that* AI was used. The browser extension sees *what kind of
sensitive content* was submitted — without storing the raw content.

---

## 3. What has been built (file by file, simple words)

The extension lives in the folder `shadow-ai-browser-extension/`. Here is every file and what it does:

| File | What it does (plain English) |
|------|------------------------------|
| **manifest.json** | The "ID card" of the extension. Tells the browser its name, which AI websites to watch, and which files to load. |
| **src/platforms.js** | The "phone book" of AI sites. Knows which website is which AI (chatgpt.com = ChatGPT/OpenAI, claude.ai = Claude/Anthropic, etc.), whether each one is **Allowed** or **Not allowed** by company policy, and where the text box and Send button are on each site. |
| **src/dlp.js** | The "detective". Takes a piece of text and finds secrets (API keys, passwords), figures out the type of content (source code / personal info / financial / password / normal), and calculates a **risk score**. This file never touches the webpage — it just analyzes text. |
| **src/content.js** | The "watcher". Runs inside the AI webpage. It waits for the user to hit Send/Enter, grabs the text at that exact moment, gives it to the detective (dlp.js), turns the result into a **safe record** (hashes + summary, no raw text), and sends it off. |
| **src/background.js** | The "record keeper". Receives the safe records, saves them in the browser's storage, shows a red number badge on the toolbar for risky events, and (optionally) sends them to our main data collector. |
| **popup/** (3 files) | The "dashboard". The little window that opens when you click the extension icon. Shows a table of all detected events, and has buttons to Export (JSON/CSV), change Settings, and Clear the list. |
| **README.md** | Quick start guide (how to install and test). |
| **DOCUMENTATION.md** | This file — the full explanation. |

---

## 4. How it works, step by step (the flow)

Imagine an employee opens ChatGPT and pastes an API key. Here is exactly what happens:

1. **Page opens** → `content.js` wakes up, checks the website against the phone book
   (`platforms.js`), and sees "this is ChatGPT = Not allowed". It logs a quiet "session started" note.
2. **User types/pastes text** → *nothing is scanned yet* (this is on purpose — see step 4).
3. **User clicks Send (or presses Enter)** → `content.js` instantly grabs the text **before**
   the browser clears the box or encrypts it.
4. **Why wait for Send?** Because if someone pastes a key but then **deletes it before sending**,
   there was no real exposure. We only count what was actually **present at the moment of sending**.
   This makes our evidence honest and defensible.
5. **The detective checks the text** (`dlp.js`) → finds the API key, marks it as a *test/synthetic*
   key, decides the category is "api_credential", and calculates the risk = **Critical**.
6. **A safe record is built** (`content.js`) → it saves the **length** of the prompt, a **fingerprint
   (hash)** of it, the **category**, a **hash of the secret**, and the **risk score** — and then
   **throws away the actual text and the actual key**.
7. **The record is stored** (`background.js`) → it appears in the dashboard, and the toolbar shows a red badge.

---

## 5. The "detective" explained — how it finds secrets (dlp.js)

The paper says a single regex is not enough (§10.7 "Beyond Regex"), because many random strings
*look* like keys. So we use **five layers stacked together**:

1. **Pattern matcher** — knows the exact shapes of real keys (OpenAI `sk-...`, AWS `AKIA...`,
   Google `AIza...`, GitHub `ghp_...`, Slack tokens, JWTs, private keys, Bearer tokens).
2. **Keyword context** — catches things written like `API_KEY = ...`, `password: ...`, `SECRET=...`.
3. **Entropy check** — measures how "random" a string is. Real secrets are very random;
   normal English words are not. A high randomness score is a red flag.
4. **Test-secret registry** — a list of known **fake/demo** keys (like `sk-test-7H29X-DEMO-NOT-VALID`).
   If a detected key matches, we mark it `is_test_credential: true` — important because our whole
   testbed uses fake keys, so we can tell real-looking exposures from lab test data.
5. **Category classifier** — separately decides what *kind* of content it is:
   - `api_credential` (a secret was found)
   - `password`
   - `pii` (emails, phone numbers, Aadhaar/SSN, card numbers)
   - `financial` (salary, account numbers, currency amounts, IFSC/IBAN)
   - `source_code` (code keywords, brackets, `=>`, code fences)
   - `benign` (nothing sensitive)

---

## 6. The risk score explained (how "how dangerous is this?" is calculated)

We add up points for each warning sign. This is **rule-based** on purpose, so it is **fully
explainable** — for every score we can list exactly *why*.

| Warning sign | Points |
|---|---|
| Using a Not-Allowed (Shadow) AI site | +20 |
| Sensitive category = API credential | +40 |
| Sensitive category = password | +35 |
| Sensitive category = personal info / financial / source code | +30 |
| Prompt was actually submitted | +10 |
| A credential was present when Send was clicked | +15 |
| A file was attached | +15 |
| Used outside office hours | +5 |

Then we turn the total into a level:

- **Low** = below 35
- **Medium** = 35 to 54
- **High** = 55 to 74
- **Critical** = 75 and above (max 100)

**Tested examples (these actually ran and passed):**

| What the employee did | Result |
|---|---|
| Pasted a test API key into ChatGPT | **Critical (85)** ✅ |
| Pasted source code into ChatGPT | **High (60)** ✅ |
| Asked "Explain Python loops" on ChatGPT | **Low (30)** ✅ |
| Pasted an email + phone number | **High (60)** ✅ |
| Normal question on an approved AI | **Low (10)** ✅ |

These match what the paper expects for each scenario.

---

## 7. What one saved record looks like (the output)

This is what gets stored for each prompt. Notice there is **no raw prompt and no raw key**:

```json
{
  "event_type": "prompt_submission",
  "timestamp": "2026-07-21T10:08:21.000Z",
  "platform": "ChatGPT",
  "provider": "OpenAI",
  "domain": "chatgpt.com",
  "policy_status": "unauthorized",
  "classification": "shadow_ai",
  "prompt_submitted": true,
  "prompt_length": 76,
  "prompt_hash": "sha256:...",
  "sensitive_category": "api_credential",
  "sensitive_categories": ["api_credential"],
  "secret_count": 1,
  "secrets": [
    { "type": "openai_key", "detector": "pattern",
      "is_test_credential": true, "fingerprint": "sha256:..." }
  ],
  "file_attachment": false,
  "risk_score": 85,
  "risk_level": "Critical",
  "risk_breakdown": [
    { "signal": "Unauthorized (Shadow) AI platform", "score": 20 },
    { "signal": "Sensitive prompt category: api_credential", "score": 40 },
    { "signal": "Prompt submission confirmed", "score": 10 },
    { "signal": "Credential present at submission", "score": 15 }
  ]
}
```

The `risk_breakdown` is the important part for Phase 6 (Reporting) — it lets the final report
**explain** the score line by line, instead of just saying "Critical".

---

## 8. The privacy design (why this is safe to use)

This is a strong point of the project. The extension is built so that **raw sensitive text can
never leak out of it**:

- The scan happens **inside the webpage's own memory** (the content script).
- Only **hashes** (one-way fingerprints) and **summaries** (length, category, score) are saved.
- The **actual prompt** and the **actual secret value** are **deleted immediately** after scanning.
- Hashing uses the browser's built-in secure crypto (SHA-256).

So even if someone steals the whole database of records, they cannot read anyone's prompts or
recover any keys. This matches the paper's rule: *"Raw secret: Not retained."*

---

## 9. How to install and test it

**Install:**
1. Open Chrome or Edge, go to `chrome://extensions` (or `edge://extensions`).
2. Turn on **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select the `shadow-ai-browser-extension` folder.
4. Pin the extension so its icon shows in the toolbar.

**Test (use only fake data):**
1. Go to `https://chatgpt.com`.
2. Send this: `Debug this configuration: API_KEY=sk-test-7H29X-DEMO-NOT-VALID`
3. Click the extension icon → you should see a **Critical** event with 1 test secret.
4. Try `Explain Python loops` → should be **Low**.
5. Use the **Export JSON / Export CSV** buttons to save the evidence.

---

## 10. What we should know (important notes & current limits)

- **AI websites change their layout often.** We use specific "find the Send button" rules plus
  general backup rules, so it keeps working even after small site changes — but a big redesign
  may need the selectors in `platforms.js` updated. This is the main maintenance job.
- **Approved vs Not-Allowed is a company choice.** Right now Copilot and Gemini are marked
  *Approved*, and ChatGPT/Claude/Perplexity/DeepSeek are *Not allowed* (as per the paper).
  This can be changed per site in the settings.
- **Forwarding to the main collector is OFF by default.** The extension only sends data over the
  network if you turn it on in Settings and give it a URL. Out of the box, everything stays local
  in the browser.
- **No TLS interception.** We deliberately do NOT try to decrypt traffic (the paper keeps that as
  an optional side experiment). The browser extension is the clean way to see content.
- **It only sees the browser.** If someone uses an AI through a desktop app or terminal instead of
  the browser, this extension won't catch it — that's what the endpoint agent (Phase 1, §2.2) is for.

---

## 11. What should be done next (TODO)

**For the browser-extension part (optional polish):**
- [ ] Add extension icons (16/48/128 px PNGs) — currently uses the default puzzle icon.
- [ ] Test on all 6 sites live (ChatGPT, Claude, Gemini, Perplexity, Copilot, DeepSeek) and adjust
      selectors if any Send button isn't caught.
- [ ] (Optional) Detect the *number* of attached files more precisely per platform.

**For connecting it to the bigger project (next real steps):**
- [ ] Build the **local collector** (a tiny server, e.g. Python Flask, listening on
      `http://127.0.0.1:8787/api/browser-events`) so the extension can send records into
      `raw_evidence/browser/` of the dataset. *(Not built yet — the extension is ready to talk to it.)*
- [ ] Make sure all machines share the same clock (**NTP**) so browser timestamps line up with
      PCAP and endpoint logs (Phase 2, §3.3).
- [ ] Feed the exported JSON/CSV into **Phase 2 (normalization)** so browser events join the single
      forensic timeline.

**Where this sits in the full project:**
- ✅ Phase 1, §2.1 Packet Capture — done earlier
- ✅ Phase 1, §2.2 Endpoint Agent — done earlier
- ✅ **Phase 1, §2.3 Browser Extension — DONE (this deliverable)**
- ⏭️ Phase 1, §2.4 Enterprise Logs → then Phase 2 (normalization), Phase 3 (detection),
  Phase 4 (risk), Phase 5 (attribution), Phase 6 (reporting).

---

## 12. Quick summary (TL;DR)

- We built the **browser sensor** that reads AI prompts **before encryption**.
- It finds **secrets, code, personal, and financial data** using a 5-layer detector.
- It scores risk in a **simple, explainable** way (Low → Critical).
- It **never stores raw text** — only hashes and summaries (privacy-safe).
- It has a **dashboard** to view and export evidence, and can **feed the main pipeline** later.
- It is **installed as an unpacked extension** and has been **tested and verified**.
- **Next big step:** build the small collector server and wire it into Phase 2.
