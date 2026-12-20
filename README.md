# VaultKit — Password, Passphrase, QR & Hash Toolkit

A client-side security toolkit that generates strong passwords and passphrases, checks password strength, creates QR codes with a hand-written encoder, and computes SHA-256 / SHA-1 hashes — entirely in the browser, with zero external dependencies and nothing ever sent to a server.

![HTML5](https://img.shields.io/badge/HTML5-E34F26?style=flat&logo=html5&logoColor=white)
![CSS3](https://img.shields.io/badge/CSS3-1572B6?style=flat&logo=css3&logoColor=white)
![JavaScript](https://img.shields.io/badge/JavaScript-F7DF1E?style=flat&logo=javascript&logoColor=black)
[![Live Demo](https://img.shields.io/badge/Live-Demo-0e9f6e?style=flat)](https://bgp0.github.io/security-toolkit-app/)

![VaultKit screenshot](screenshot.png)

## Overview

Most online password generators ask you to trust a server you cannot inspect. VaultKit takes the opposite approach: it is a single static page where every operation — random generation, strength analysis, QR encoding, hashing — happens locally with the Web Crypto API and vanilla JavaScript. There are no accounts, no analytics, no network requests with your input, and no storage: the generated-password history lives only in page memory and disappears on reload. You can save the page and use it fully offline.

It is built for anyone who needs a strong, unique password or passphrase, wants an honest second opinion on an existing password, or needs a quick QR code or hash without handing the underlying text to a third-party website.

## Features

### Password generator
- Length from 8 to 64 characters (default 20)
- Toggleable character classes: uppercase, lowercase, digits, symbols
- "Exclude ambiguous" option that removes `I`, `l`, `1`, `O`, `0`, `|` for passwords you may need to read aloud or type by hand
- Cryptographic randomness via `crypto.getRandomValues` with rejection sampling, so every character in the pool is equally likely (no modulo bias)
- At least one character from each selected class is guaranteed, then the result is shuffled with a Fisher–Yates shuffle driven by the same random source
- Live entropy meter (bits, strength label, pool size)
- Session history of the last 20 generated passwords, each with its own copy button, plus a clear-history button — kept in memory only, never written to disk or `localStorage`
- Copy-to-clipboard with visual feedback (Clipboard API with a fallback for older browsers)

### Password strength checker
- 0–100 score with a colour-coded meter and plain-language label (Very weak → Excellent)
- Estimated entropy in bits, password length, and an offline crack-time estimate assuming a fast attack at 10 billion guesses per second against a leaked hash
- Nine pass/fail checks: length (12+ and 16+), mixed case, digit, symbol, common-password list, keyboard walks/sequences (`qwerty`, `abcd`, `1234`), repeated characters/patterns, and years/dates
- Penalty-based scoring: predictable structure (sequences, repeats, single character class, common passwords) reduces the entropy estimate instead of just counting characters
- Tailored suggestions based on what the password is missing
- Show/hide toggle; the checked password is never stored, logged, or sent anywhere

### Passphrase generator
- 3–10 random words drawn uniformly from a built-in list of 256 common words (exactly 8 bits of entropy per word, so a 5-word phrase is 40 bits before options)
- Separator choice: hyphen, underscore, dot, space, or none
- Optional capitalization of each word and an optional random two-digit number (adds ≈6.6 bits)
- Live entropy readout and copy button

### QR code generator (written from scratch)
- A complete QR encoder implemented in vanilla JavaScript — no QR library: byte mode with UTF-8 encoding, error-correction level M, Reed–Solomon error correction over GF(256), block interleaving, automatic version selection (1–10), all eight mask patterns evaluated with the four ISO penalty rules, and format/version information via BCH codes
- Capacity: up to 213 bytes at version 10-M (shorter inputs automatically use a smaller, denser-to-scan version); over-capacity input shows a clear error instead of a broken code
- Live preview on `<canvas>` with a proper 4-module quiet zone, adjustable image size (160–640 px, rendered at an exact integer module scale so it stays crisp) and module colour
- Download as PNG, or copy the image straight to the clipboard (where the browser supports image clipboard writes)
- Shows the chosen version, module count, mask, and final image size; byte counter updates as you type

### Hash tool
- SHA-256 and SHA-1 digests computed with `crypto.subtle.digest`, updating live as you type, each with a copy button
- Compare-two-hashes tool that ignores case and whitespace and reports match/mismatch (including length differences) — handy for verifying file fingerprints
- Includes a plain warning that a plain hash is not a safe way to store passwords, and that SHA-1 is legacy

### General
- Tabbed interface with full keyboard support (arrow keys move between tabs, `aria-selected`/`role="tablist"` semantics)
- Responsive layout that collapses to a single column on small screens
- Zero external dependencies: no frameworks, fonts, CDNs, or images — three files total

## Demo

Live demo: **https://bgp0.github.io/security-toolkit-app/**

Try it: generate a 20-character password, paste it into the Strength Checker tab, then open the QR Code tab and scan the default code with your phone camera.

## Tech stack & how it was built

- **HTML5** — semantic structure, one `<section class="panel">` per tool, ARIA tab pattern, labelled form controls
- **CSS3** — custom properties for the palette, CSS grid for the two-column control layouts, a single 760px breakpoint for mobile, `:focus-visible` outlines for keyboard users
- **Vanilla JavaScript (ES2020)** — no build step; the pure logic functions are separated from DOM wiring and exported when loaded under Node, so they can be unit-tested outside the browser

### Architecture

`js/main.js` is organised in layers:

1. **Shared helpers** — `randomInt()` (rejection sampling over `crypto.getRandomValues`, avoiding modulo bias), `copyText()`/`copyWithFeedback()` (Clipboard API + `execCommand` fallback), entropy labelling/colouring.
2. **Password generator** — `buildPool()` assembles the character pool from the selected classes (applying the ambiguous-character filter); `generatePassword()` guarantees one character per class, fills from the pool, and shuffles.
3. **Strength checker** — `analyzePassword()` computes a pool-based entropy estimate, applies structural penalties, and returns score, checks, suggestions, and crack-time inputs; `formatCrackTime()` renders durations from seconds up to "longer than the age of the universe".
4. **Passphrase generator** — a 256-word list plus `generatePassphrase()`.
5. **QR encoder** — `encodeQR()` and its helpers (see below).
6. **Hash tool** — `hashText()` over SubtleCrypto with a request counter so fast typing can't render stale digests out of order.
7. **DOM wiring** — guarded by `typeof document !== "undefined"`, binds each panel's controls and renders initial state (a password, a passphrase, and the default QR code are generated on load).

### Entropy math

- Passwords: `bits = length × log2(poolSize)`. With all four classes the pool is 89 characters, so the default 20-character password is ≈130 bits. (Guaranteeing one character per class makes the true value a fraction of a bit lower; the displayed figure is the nominal pool entropy.)
- Passphrases: `bits = words × log2(256) = words × 8`, plus `log2(100) ≈ 6.6` bits when the optional number is enabled. Capitalization and separator choice are formatting, not randomness, so they add 0 bits — the UI says "entropy from word choice alone" for exactly this reason.
- Strength checker: starts from the pool estimate for the classes actually present, then subtracts penalties (e.g. −12 bits for a keyboard walk, entropy capped at 8 bits for known common passwords). Crack time assumes an average of half the search space at 10¹⁰ guesses/second: `seconds = 2^(bits−1) / 10^10`.

### QR encoding approach

`encodeQR(text)` follows ISO/IEC 18004 for byte mode at error-correction level M:

1. UTF-8 encode the text and pick the smallest version (1–10) whose data capacity fits (`qrByteCapacity()`; version 10-M holds 213 bytes).
2. Build the bitstream: mode indicator `0100`, character count (8 bits up to version 9, 16 bits at version 10), data bytes, terminator, byte alignment, and alternating `0xEC`/`0x11` pad bytes.
3. Split into the block groups from the level-M EC table (`QR_EC_TABLE_M`), compute Reed–Solomon error-correction codewords per block over GF(256) with primitive polynomial `0x11D` (`reedSolomonEc()`), and interleave data then EC codewords.
4. Draw function patterns (finder, alignment, timing, dark module, reserved format cells, version information for versions 7+) into a module matrix.
5. Place data bits in the standard two-column zigzag, apply each of the eight mask patterns in turn, draw the BCH format information for that mask, score the result with the four ISO penalty rules (runs, 2×2 blocks, finder-like patterns, dark-ratio deviation), and keep the lowest-penalty mask.
6. Render to canvas at an integer pixels-per-module scale with a 4-module quiet zone.

The encoder was verified in Node by reverse-decoding generated matrices: reading the format bits back, unmasking, de-interleaving, checking that every block's Reed–Solomon syndromes are zero, and parsing the payload — across versions 1–10, the 213-byte maximum, and multi-byte UTF-8 input.

### Privacy by design

Nothing leaves the browser. There is no backend, no `localStorage`/`sessionStorage`, no cookies, and no third-party requests. Secrets exist only in page memory (and your clipboard, when you copy them).

### Accessibility

Labelled controls, `aria-live` feedback regions for copy actions and comparison results, visible focus outlines, keyboard-operable tabs, and colour choices that don't rely on the meter colour alone (numeric score and text label are always shown).

## Project structure

```
security-toolkit-app/
├── index.html        # Page structure: header, hero, five tool panels
├── css/
│   └── style.css     # All styling (custom properties, grid, responsive)
├── js/
│   └── main.js       # Generators, strength analysis, QR encoder, hashing, DOM wiring
├── screenshot.png    # README screenshot (1400×900)
└── README.md
```

## Getting started

No build step and no dependencies. Either open the live demo, or run it locally:

```bash
git clone https://github.com/bgp0/security-toolkit-app.git
cd security-toolkit-app
# then simply open index.html in a browser, or serve it:
python3 -m http.server 8000
# visit http://localhost:8000
```

Note: the Clipboard API and `crypto.subtle` require a secure context (HTTPS or `localhost`); opening via `file://` still works in most browsers, and copy falls back to a legacy method where needed.

## Usage guide

- **Password Generator** — pick a length and character classes; a new password is generated whenever you change an option or press Regenerate. Copy it, or pick an earlier one from the session history. Tick "Exclude ambiguous" if you will type the password by hand.
- **Strength Checker** — type or paste a password (use Show to reveal it). Read the score, checks, and suggestions; treat the crack time as a rough offline-attack estimate, not a guarantee.
- **Passphrase** — choose 5+ words for a memorable master password (6–7 words for high-value accounts), pick a separator, optionally add a number, and copy.
- **QR Code** — type text or a URL (up to 213 bytes), adjust size/colour if you like, then Download PNG or Copy image. Scan the preview with your phone to verify before printing.
- **Hash Tool** — type text to see its SHA-256 and SHA-1 digests live; paste two hashes into the compare fields to check whether they match.

## Roadmap / future improvements

- Larger passphrase wordlist (e.g. the 7,776-word EFF list, ≈12.9 bits per word)
- QR: support error-correction levels L/Q/H and versions beyond 10; optional logo overlay
- Strength checker: dictionary-word and l33t-substitution detection, closer to zxcvbn-style estimation
- Password generator: "pronounceable" mode and per-site rules (max length, allowed symbols)
- Optional dark theme

## License

MIT — free to use, copy, and modify. VaultKit is a demonstration project: it generates credentials locally and correctly, but always store real passwords in a reputable password manager and enable two-factor authentication where available.
