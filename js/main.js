"use strict";
/* VaultKit — client-side security toolkit.
   Everything runs locally: Web Crypto for randomness and hashing,
   a hand-written QR encoder (byte mode, EC level M, versions 1-10),
   and no network calls, storage, or external dependencies. */

/* ================================================================
   Shared helpers
   ================================================================ */

/** Uniform random integer in [0, max) via rejection sampling. */
function randomInt(max) {
  if (!Number.isInteger(max) || max <= 0) throw new RangeError("max must be a positive integer");
  const limit = Math.floor(0x100000000 / max) * max;
  const buf = new Uint32Array(1);
  let value;
  do {
    crypto.getRandomValues(buf);
    value = buf[0];
  } while (value >= limit);
  return value % max;
}

function shuffleInPlace(arr) {
  for (let i = arr.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}

function entropyLabel(bits) {
  if (bits < 40) return "weak";
  if (bits < 60) return "fair";
  if (bits < 80) return "strong";
  if (bits < 110) return "very strong";
  return "excellent";
}

function meterColor(bits) {
  if (bits < 40) return "#dc2626";
  if (bits < 60) return "#d97706";
  if (bits < 80) return "#65a30d";
  return "#0e9f6e";
}

async function copyText(text) {
  if (!text) return false;
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch (err) {
    // Fallback for older browsers / non-secure contexts.
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
    ta.remove();
    return ok;
  }
}

function flashFeedback(el, message) {
  if (!el) return;
  el.textContent = message;
  clearTimeout(el._flashTimer);
  el._flashTimer = setTimeout(() => { el.textContent = ""; }, 2600);
}

async function copyWithFeedback(text, feedbackEl, button) {
  const ok = await copyText(text);
  flashFeedback(feedbackEl, ok ? "Copied to clipboard." : "Copy failed — select the text and copy it manually.");
  if (ok && button) {
    const original = button.textContent;
    button.textContent = "Copied ✓";
    setTimeout(() => { button.textContent = original; }, 1600);
  }
  return ok;
}

/* ================================================================
   Password generator
   ================================================================ */

const CHAR_CLASSES = {
  upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  lower: "abcdefghijklmnopqrstuvwxyz",
  digits: "0123456789",
  symbols: "!@#$%^&*()-_=+[]{};:,.<>?/~"
};
const AMBIGUOUS = "Il1O0|";

function buildPool(options) {
  let pool = "";
  const classes = [];
  for (const key of ["upper", "lower", "digits", "symbols"]) {
    if (!options[key]) continue;
    let chars = CHAR_CLASSES[key];
    if (options.excludeAmbiguous) {
      chars = [...chars].filter((c) => !AMBIGUOUS.includes(c)).join("");
    }
    if (chars) { classes.push(chars); pool += chars; }
  }
  return { pool, classes };
}

function generatePassword(length, options) {
  const { pool, classes } = buildPool(options);
  if (!pool) return null;
  const chars = [];
  // Guarantee at least one character from each selected class…
  for (const cls of classes) chars.push(cls[randomInt(cls.length)]);
  // …fill the rest uniformly from the whole pool, then shuffle so the
  // guaranteed characters are not in predictable positions.
  while (chars.length < length) chars.push(pool[randomInt(pool.length)]);
  shuffleInPlace(chars);
  return {
    password: chars.slice(0, length).join(""),
    poolSize: pool.length,
    entropyBits: length * Math.log2(pool.length)
  };
}

/* ================================================================
   Strength checker
   ================================================================ */

const COMMON_PASSWORDS = new Set([
  "password", "123456", "123456789", "12345678", "12345", "1234567", "qwerty",
  "abc123", "football", "monkey", "letmein", "dragon", "master", "sunshine",
  "iloveyou", "princess", "admin", "welcome", "shadow", "superman", "michael",
  "ninja", "mustang", "password1", "1234567890", "charlie", "aa123456",
  "donald", "freedom", "whatever", "qazwsx", "trustno1", "starwars",
  "computer", "michelle", "jessica", "pepper", "111111", "zxcvbn", "555555",
  "11111111", "131313", "baseball", "soccer", "hockey", "killer", "george",
  "samsung", "asdfgh", "andrew", "joshua", "daniel", "matrix", "hello",
  "secret", "summer", "winter", "login", "passw0rd", "p@ssw0rd", "qwerty123",
  "1q2w3e4r", "football1", "baseball1", "sunshine1", "iloveyou1", "admin123"
]);

const KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"];

function hasSequence(pw, minRun) {
  const lower = pw.toLowerCase();
  let run = 1;
  for (let i = 1; i < lower.length; i++) {
    const diff = lower.charCodeAt(i) - lower.charCodeAt(i - 1);
    if (diff === 1 || diff === -1) {
      run++;
      if (run >= minRun) return true;
    } else run = 1;
  }
  for (const row of KEYBOARD_ROWS) {
    for (let i = 0; i + minRun <= row.length; i++) {
      const chunk = row.slice(i, i + minRun);
      if (lower.includes(chunk) || lower.includes([...chunk].reverse().join(""))) return true;
    }
  }
  return false;
}

function analyzePassword(pw) {
  const checks = [];
  const suggestions = [];
  if (!pw) return { score: 0, label: "Waiting for input", entropyBits: 0, crackSeconds: 0, checks, suggestions };

  const hasLower = /[a-z]/.test(pw);
  const hasUpper = /[A-Z]/.test(pw);
  const hasDigit = /[0-9]/.test(pw);
  const hasSymbol = /[^A-Za-z0-9]/.test(pw);
  const classCount = [hasLower, hasUpper, hasDigit, hasSymbol].filter(Boolean).length;
  const isCommon = COMMON_PASSWORDS.has(pw.toLowerCase());
  const sequence = hasSequence(pw, 4);
  const repeated = /(.)\1{2,}/.test(pw);
  const repeatedPattern = /^(.{2,})\1+$/.test(pw);
  const hasYear = /(19|20)\d{2}/.test(pw);
  const onlyOneClass = classCount === 1;

  checks.push({ pass: pw.length >= 12, text: "At least 12 characters" + (pw.length >= 12 ? "" : ` (currently ${pw.length})`) });
  checks.push({ pass: pw.length >= 16, text: "At least 16 characters (recommended)" });
  checks.push({ pass: hasLower && hasUpper, text: "Mixes uppercase and lowercase letters" });
  checks.push({ pass: hasDigit, text: "Contains a digit" });
  checks.push({ pass: hasSymbol, text: "Contains a symbol" });
  checks.push({ pass: !isCommon, text: "Not on the common-password list" });
  checks.push({ pass: !sequence, text: "No keyboard walks or sequences (qwerty, abcd, 1234…)" });
  checks.push({ pass: !repeated && !repeatedPattern, text: "No repeated characters or patterns (aaa, abcabc…)" });
  checks.push({ pass: !hasYear, text: "No year or obvious date" });

  // Pool-based entropy estimate, then penalties for predictable structure.
  let pool = 0;
  if (hasLower) pool += 26;
  if (hasUpper) pool += 26;
  if (hasDigit) pool += 10;
  if (hasSymbol) pool += 33;
  let bits = pw.length * Math.log2(Math.max(pool, 1));
  if (onlyOneClass) bits *= 0.85;
  if (sequence) bits -= 12;
  if (repeated) bits -= 8;
  if (repeatedPattern) bits *= 0.5;
  if (hasYear) bits -= 6;
  if (isCommon) bits = Math.min(bits, 8);
  bits = Math.max(0, bits);

  if (isCommon) suggestions.push("This is a very common password — attackers try it first. Replace it completely.");
  if (pw.length < 12) suggestions.push("Make it longer: length beats complexity. Aim for 16+ characters or a 5-word passphrase.");
  else if (pw.length < 16) suggestions.push("Good length — stretching to 16+ characters would make it much harder to crack.");
  if (!hasUpper || !hasLower) suggestions.push("Mix uppercase and lowercase letters.");
  if (!hasDigit) suggestions.push("Add a digit or two, placed unpredictably (not just at the end).");
  if (!hasSymbol) suggestions.push("Add a symbol such as !, #, or -.");
  if (sequence) suggestions.push("Avoid keyboard walks and sequences like qwerty, abcd or 1234.");
  if (repeated || repeatedPattern) suggestions.push("Avoid repeating the same character or pattern.");
  if (hasYear) suggestions.push("Avoid years and dates — they are easy to guess.");
  if (suggestions.length === 0) suggestions.push("This looks strong. Use a unique password for every account and enable two-factor authentication.");

  const score = Math.max(0, Math.min(100, Math.round((bits / 110) * 100)));
  const label = isCommon ? "Very weak — common password"
    : bits < 28 ? "Very weak"
    : bits < 40 ? "Weak"
    : bits < 60 ? "Fair"
    : bits < 80 ? "Strong"
    : bits < 110 ? "Very strong" : "Excellent";
  // Average guesses to crack = half the search space, at 10^10 guesses/sec.
  const crackSeconds = Math.pow(2, bits - 1) / 1e10;
  return { score, label, entropyBits: bits, crackSeconds, checks, suggestions };
}

function formatCrackTime(seconds) {
  if (!isFinite(seconds)) return "longer than the age of the universe";
  if (seconds < 1) return "instantly";
  if (seconds < 60) return Math.round(seconds) + " seconds";
  const minutes = seconds / 60;
  if (minutes < 60) return Math.round(minutes) + " minutes";
  const hours = minutes / 60;
  if (hours < 24) return Math.round(hours) + " hours";
  const days = hours / 24;
  if (days < 365) return Math.round(days) + " days";
  const years = days / 365.25;
  if (years < 1000) return Math.round(years).toLocaleString("en-US") + " years";
  if (years < 1e6) return Math.round(years / 1e3).toLocaleString("en-US") + " thousand years";
  if (years < 1e9) return (years / 1e6).toFixed(1).replace(/\.0$/, "") + " million years";
  if (years < 1.38e10) return (years / 1e9).toFixed(1).replace(/\.0$/, "") + " billion years";
  return "longer than the age of the universe";
}

/* ================================================================
   Passphrase generator — 256 common words (8 bits of entropy each)
   ================================================================ */

const WORDLIST = [
  "otter","falcon","badger","heron","lynx","panda","koala","zebra","moose","bison","cobra","raven","walrus","gecko","puffin","donkey",
  "monkey","turtle","rabbit","beaver","camel","dolphin","eagle","ferret","gorilla","hedgehog","iguana","jaguar","kangaroo","lemur","marmot","narwhal",
  "willow","cedar","maple","birch","juniper","harbor","meadow","canyon","glacier","lagoon","summit","valley","forest","desert","island","river",
  "ocean","breeze","thunder","rainbow","sunset","sunrise","autumn","winter","spring","summer","monsoon","eclipse","comet","meteor","aurora","horizon",
  "lantern","compass","anchor","kettle","basket","mirror","candle","ladder","hammer","needle","pillow","blanket","bottle","camera","guitar","violin",
  "trumpet","pocket","wallet","ribbon","button","marble","velvet","copper","silver","golden","crystal","amber","ivory","coral","pearl","opal",
  "mango","lemon","peach","melon","berry","almond","walnut","hazelnut","cinnamon","vanilla","ginger","pepper","basil","mint","honey","coffee",
  "cocoa","biscuit","muffin","waffle","pancake","noodle","dumpling","pretzel","bagel","cheddar","apricot","plum","cherry","grape","kiwi","papaya",
  "village","castle","temple","market","museum","library","theater","garden","bridge","tower","lighthouse","cottage","cabin","studio","gallery","plaza",
  "journey","quest","trail","pathway","railway","airport","station","depot","tunnel","viaduct","causeway","boardwalk","footpath","crossroad","milestone","signpost",
  "whisper","murmur","echo","melody","rhythm","harmony","chorus","ballad","poem","story","legend","fable","riddle","puzzle","secret","treasure",
  "beacon","signal","rocket","satellite","telescope","microscope","periscope","gyroscope","pendulum","metronome","abacus","sundial","hourglass","keystone","cornerstone","archway",
  "scarlet","azure","emerald","violet","crimson","indigo","turquoise","magenta","saffron","lavender","burgundy","charcoal","bronze","pewter","granite","basalt",
  "nebula","quasar","pulsar","zenith","nadir","solstice","equinox","twilight","midnight","daybreak","starlight","moonlight","sunlight","tidepool","seashell","driftwood",
  "orchard","vineyard","pasture","prairie","savanna","tundra","wetland","marshland","highland","lowland","woodland","shrubland","grassland","coastline","riverbank","lakeshore",
  "notebook","pencil","crayon","scissors","ruler","eraser","backpack","satchel","briefcase","suitcase","umbrella","raincoat","mitten","scarf","sweater","jacket"
];

function generatePassphrase(count, separator, capitalize, addNumber) {
  const words = [];
  for (let i = 0; i < count; i++) {
    let word = WORDLIST[randomInt(WORDLIST.length)];
    if (capitalize) word = word[0].toUpperCase() + word.slice(1);
    words.push(word);
  }
  let phrase = words.join(separator);
  let bits = count * Math.log2(WORDLIST.length);
  if (addNumber) {
    const num = randomInt(100); // 00-99, adds log2(100) ≈ 6.6 bits
    phrase += (separator || "-") + String(num).padStart(2, "0");
    bits += Math.log2(100);
  }
  return { phrase, entropyBits: bits };
}

/* ================================================================
   QR code encoder — byte mode, EC level M, versions 1-10
   Written from the QR specification (ISO/IEC 18004):
   GF(256) Reed-Solomon, block interleaving, mask evaluation.
   ================================================================ */

// Error-correction block table for level M: ec codewords per block,
// and groups of [block count, data codewords per block].
const QR_EC_TABLE_M = [
  null,
  { ec: 10, groups: [[1, 16]] },
  { ec: 16, groups: [[1, 28]] },
  { ec: 26, groups: [[1, 44]] },
  { ec: 18, groups: [[2, 32]] },
  { ec: 24, groups: [[2, 43]] },
  { ec: 16, groups: [[4, 27]] },
  { ec: 18, groups: [[4, 31]] },
  { ec: 22, groups: [[2, 38], [2, 39]] },
  { ec: 22, groups: [[3, 36], [2, 37]] },
  { ec: 26, groups: [[4, 43], [1, 44]] }
];
const QR_ALIGNMENT_CENTERS = [
  null, [], [6, 18], [6, 22], [6, 26], [6, 30],
  [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50]
];
const QR_REMAINDER_BITS = [0, 0, 7, 7, 7, 7, 7, 0, 0, 0, 0];
const QR_MAX_VERSION = 10;

function qrDataCodewords(version) {
  return QR_EC_TABLE_M[version].groups.reduce((sum, [n, dc]) => sum + n * dc, 0);
}
function qrByteCapacity(version) {
  const headerBits = 4 + (version <= 9 ? 8 : 16);
  return Math.floor((qrDataCodewords(version) * 8 - headerBits) / 8);
}

// GF(256) arithmetic with primitive polynomial x^8+x^4+x^3+x^2+1 (0x11D).
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(function initGalois() {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
})();
function gfMul(a, b) {
  return a === 0 || b === 0 ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

/** Reed-Solomon error-correction codewords for one data block. */
function reedSolomonEc(data, ecLength) {
  // Generator polynomial ∏(x - α^i) for i in 0..ecLength-1.
  let generator = [1];
  for (let i = 0; i < ecLength; i++) {
    const next = new Array(generator.length + 1).fill(0);
    for (let j = 0; j < generator.length; j++) {
      next[j] ^= gfMul(generator[j], GF_EXP[i]);
      next[j + 1] ^= generator[j];
    }
    generator = next;
  }
  const remainder = new Array(ecLength).fill(0);
  for (const byte of data) {
    const factor = byte ^ remainder.shift();
    remainder.push(0);
    for (let i = 0; i < ecLength; i++) {
      remainder[i] ^= gfMul(generator[ecLength - 1 - i], factor);
    }
  }
  return remainder;
}

function qrBuildDataCodewords(bytes, version) {
  const capacityBits = qrDataCodewords(version) * 8;
  const bits = [];
  const push = (value, length) => {
    for (let i = length - 1; i >= 0; i--) bits.push((value >>> i) & 1);
  };
  push(0b0100, 4);                          // byte mode indicator
  push(bytes.length, version <= 9 ? 8 : 16); // character count
  for (const b of bytes) push(b, 8);
  push(0, Math.min(4, capacityBits - bits.length)); // terminator
  while (bits.length % 8 !== 0) bits.push(0);       // byte align
  const padBytes = [0xec, 0x11];
  for (let i = 0; bits.length < capacityBits; i++) push(padBytes[i % 2], 8);
  const codewords = [];
  for (let i = 0; i < bits.length; i += 8) {
    let byte = 0;
    for (let j = 0; j < 8; j++) byte = (byte << 1) | bits[i + j];
    codewords.push(byte);
  }
  return codewords;
}

function qrInterleave(dataCodewords, version) {
  const { ec, groups } = QR_EC_TABLE_M[version];
  const blocks = [];
  let offset = 0;
  for (const [count, dc] of groups) {
    for (let i = 0; i < count; i++) {
      const data = dataCodewords.slice(offset, offset + dc);
      offset += dc;
      blocks.push({ data, ec: reedSolomonEc(data, ec) });
    }
  }
  const result = [];
  const maxData = Math.max(...blocks.map((b) => b.data.length));
  for (let i = 0; i < maxData; i++) {
    for (const block of blocks) if (i < block.data.length) result.push(block.data[i]);
  }
  for (let i = 0; i < ec; i++) {
    for (const block of blocks) result.push(block.ec[i]);
  }
  return result;
}

function qrFormatBits(mask) {
  const data = (0b00 << 3) | mask; // EC level M indicator is 00
  let rem = data;
  for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
  return ((data << 10) | rem) ^ 0x5412;
}

function qrVersionBits(version) {
  let rem = version;
  for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
  return (version << 12) | rem;
}

const QR_MASK_FUNCTIONS = [
  (r, c) => (r + c) % 2 === 0,
  (r) => r % 2 === 0,
  (r, c) => c % 3 === 0,
  (r, c) => (r + c) % 3 === 0,
  (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0,
  (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
  (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0,
  (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0
];

/** Build the module matrix for a version, with function patterns drawn
    and data modules left as null (reserved=false). */
function qrBlankMatrix(version) {
  const size = version * 4 + 17;
  const modules = Array.from({ length: size }, () => new Array(size).fill(null));
  const reserved = Array.from({ length: size }, () => new Array(size).fill(false));
  const set = (x, y, dark) => {
    if (x >= 0 && x < size && y >= 0 && y < size) {
      modules[y][x] = dark;
      reserved[y][x] = true;
    }
  };

  // Finder patterns with separators.
  for (const [fx, fy] of [[0, 0], [size - 7, 0], [0, size - 7]]) {
    for (let dy = -1; dy <= 7; dy++) {
      for (let dx = -1; dx <= 7; dx++) {
        const inPattern = dx >= 0 && dx <= 6 && dy >= 0 && dy <= 6;
        const dark = inPattern && (
          dx === 0 || dx === 6 || dy === 0 || dy === 6 ||
          (dx >= 2 && dx <= 4 && dy >= 2 && dy <= 4)
        );
        set(fx + dx, fy + dy, dark);
      }
    }
  }
  // Alignment patterns (skipping the three finder corners).
  const centers = QR_ALIGNMENT_CENTERS[version];
  for (const cy of centers) {
    for (const cx of centers) {
      const corner = (cx === centers[0] && cy === centers[0]) ||
        (cx === centers[0] && cy === centers[centers.length - 1]) ||
        (cx === centers[centers.length - 1] && cy === centers[0]);
      if (corner) continue;
      for (let dy = -2; dy <= 2; dy++) {
        for (let dx = -2; dx <= 2; dx++) {
          set(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
        }
      }
    }
  }
  // Timing patterns.
  for (let i = 8; i < size - 8; i++) {
    set(i, 6, i % 2 === 0);
    set(6, i, i % 2 === 0);
  }
  // Reserve format-information cells (values drawn after mask choice).
  for (let i = 0; i <= 5; i++) { set(8, i, false); set(i, 8, false); }
  set(8, 7, false); set(8, 8, false); set(7, 8, false);
  for (let i = 0; i < 8; i++) set(size - 1 - i, 8, false);
  for (let i = 0; i < 7; i++) set(8, size - 1 - i, false);
  set(8, size - 8, true); // dark module
  // Version information (versions 7+).
  if (version >= 7) {
    const bits = qrVersionBits(version);
    for (let i = 0; i < 18; i++) {
      const dark = ((bits >>> i) & 1) === 1;
      set(size - 11 + (i % 3), Math.floor(i / 3), dark);
      set(Math.floor(i / 3), size - 11 + (i % 3), dark);
    }
  }
  return { modules, reserved, size };
}

function qrDrawFormat(modules, size, mask) {
  const bits = qrFormatBits(mask);
  const bit = (i) => ((bits >>> i) & 1) === 1;
  for (let i = 0; i <= 5; i++) modules[i][8] = bit(i);
  modules[7][8] = bit(6);
  modules[8][8] = bit(7);
  modules[8][7] = bit(8);
  for (let i = 9; i < 15; i++) modules[8][14 - i] = bit(i);
  for (let i = 0; i < 8; i++) modules[8][size - 1 - i] = bit(i);
  for (let i = 8; i < 15; i++) modules[size - 15 + i][8] = bit(i);
  modules[size - 8][8] = true; // dark module
}

/** Mask penalty score (the four ISO evaluation rules; lower is better). */
function qrPenalty(modules, size) {
  let penalty = 0;
  const lines = [];
  for (let y = 0; y < size; y++) lines.push(modules[y]);
  for (let x = 0; x < size; x++) lines.push(modules.map((row) => row[x]));

  // Rule 1: runs of 5+ same-colour modules.
  for (const line of lines) {
    let run = 1;
    for (let i = 1; i <= size; i++) {
      if (i < size && line[i] === line[i - 1]) run++;
      else {
        if (run >= 5) penalty += 3 + (run - 5);
        run = 1;
      }
    }
  }
  // Rule 2: 2x2 blocks of the same colour.
  for (let y = 0; y < size - 1; y++) {
    for (let x = 0; x < size - 1; x++) {
      const c = modules[y][x];
      if (c === modules[y][x + 1] && c === modules[y + 1][x] && c === modules[y + 1][x + 1]) {
        penalty += 3;
      }
    }
  }
  // Rule 3: finder-like patterns with a 4-module light run on either side.
  const patternA = [true, false, true, true, true, false, true, false, false, false, false];
  const patternB = [false, false, false, false, true, false, true, true, true, false, true];
  for (const line of lines) {
    for (let i = 0; i + 11 <= size; i++) {
      const window = line.slice(i, i + 11);
      if (patternA.every((v, j) => window[j] === v) ||
          patternB.every((v, j) => window[j] === v)) penalty += 40;
    }
  }
  // Rule 4: deviation from a 50% dark-module ratio.
  let dark = 0;
  for (const row of modules) for (const cell of row) if (cell) dark++;
  const percent = (dark * 100) / (size * size);
  penalty += Math.floor(Math.abs(percent - 50) / 5) * 10;
  return penalty;
}

/**
 * Encode text as a QR matrix. Returns { modules, version, mask, size }
 * or null when the UTF-8 bytes exceed version 10-M capacity (213 bytes).
 */
function encodeQR(text) {
  const bytes = new TextEncoder().encode(text);
  let version = 0;
  for (let v = 1; v <= QR_MAX_VERSION; v++) {
    if (bytes.length <= qrByteCapacity(v)) { version = v; break; }
  }
  if (!version) return null;

  const codewords = qrInterleave(qrBuildDataCodewords(bytes, version), version);
  const dataBits = [];
  for (const cw of codewords) {
    for (let i = 7; i >= 0; i--) dataBits.push((cw >>> i) & 1);
  }
  for (let i = 0; i < QR_REMAINDER_BITS[version]; i++) dataBits.push(0);

  let best = null;
  for (let mask = 0; mask < 8; mask++) {
    const { modules, reserved, size } = qrBlankMatrix(version);
    // Place data bits in the standard two-column zigzag from bottom-right.
    let bitIndex = 0;
    let upward = true;
    for (let col = size - 1; col > 0; col -= 2) {
      if (col === 6) col = 5; // skip the vertical timing column
      for (let step = 0; step < size; step++) {
        const row = upward ? size - 1 - step : step;
        for (const x of [col, col - 1]) {
          if (reserved[row][x]) continue;
          let dark = bitIndex < dataBits.length ? dataBits[bitIndex++] === 1 : false;
          if (QR_MASK_FUNCTIONS[mask](row, x)) dark = !dark;
          modules[row][x] = dark;
        }
      }
      upward = !upward;
    }
    qrDrawFormat(modules, size, mask);
    const penalty = qrPenalty(modules, size);
    if (!best || penalty < best.penalty) best = { modules, version, mask, size, penalty };
  }
  return best;
}

/* ================================================================
   Hash tool
   ================================================================ */

async function hashText(algorithm, text) {
  const digest = await crypto.subtle.digest(algorithm, new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function normalizeHash(value) {
  return value.replace(/\s+/g, "").toLowerCase();
}

/* ================================================================
   DOM wiring (browser only; the pure functions above are also
   exported for Node unit tests)
   ================================================================ */

if (typeof document !== "undefined") {
  const $ = (id) => document.getElementById(id);

  /* ---------- Tabs ---------- */
  const tabs = [...document.querySelectorAll(".tab")];
  function activateTab(tab, focus) {
    for (const t of tabs) {
      const active = t === tab;
      t.classList.toggle("active", active);
      t.setAttribute("aria-selected", String(active));
      const panel = $("panel-" + t.dataset.tab);
      panel.classList.toggle("active", active);
      panel.hidden = !active;
    }
    if (focus) tab.focus();
  }
  tabs.forEach((tab, index) => {
    tab.addEventListener("click", () => activateTab(tab, false));
    tab.addEventListener("keydown", (event) => {
      let next = null;
      if (event.key === "ArrowRight") next = tabs[(index + 1) % tabs.length];
      if (event.key === "ArrowLeft") next = tabs[(index - 1 + tabs.length) % tabs.length];
      if (next) { event.preventDefault(); activateTab(next, true); }
    });
  });

  /* ---------- Password generator ---------- */
  const genHistory = [];
  let currentPassword = "";

  function genOptions() {
    return {
      upper: $("gen-upper").checked,
      lower: $("gen-lower").checked,
      digits: $("gen-digits").checked,
      symbols: $("gen-symbols").checked,
      excludeAmbiguous: $("gen-ambiguous").checked
    };
  }

  function renderHistory() {
    const list = $("gen-history");
    list.innerHTML = "";
    $("gen-history-empty").hidden = genHistory.length > 0;
    for (const pw of genHistory) {
      const li = document.createElement("li");
      const span = document.createElement("span");
      span.className = "mono";
      span.textContent = pw;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-small btn-ghost";
      btn.textContent = "Copy";
      btn.addEventListener("click", () => copyWithFeedback(pw, $("gen-feedback"), btn));
      li.append(span, btn);
      list.appendChild(li);
    }
  }

  function regeneratePassword() {
    const length = Number($("gen-length").value);
    $("gen-length-value").textContent = length;
    const result = generatePassword(length, genOptions());
    const warning = $("gen-warning");
    if (!result) {
      warning.hidden = false;
      currentPassword = "";
      $("gen-output").textContent = "Select a character set";
      $("gen-entropy").textContent = "0 bits";
      $("gen-entropy-label").textContent = "—";
      $("gen-pool").textContent = "0";
      $("gen-entropy-bar").style.width = "0";
      return;
    }
    warning.hidden = true;
    currentPassword = result.password;
    $("gen-output").textContent = result.password;
    const bits = Math.round(result.entropyBits);
    $("gen-entropy").textContent = bits + " bits";
    $("gen-entropy-label").textContent = entropyLabel(result.entropyBits);
    $("gen-pool").textContent = result.poolSize;
    const bar = $("gen-entropy-bar");
    bar.style.width = Math.min(100, (result.entropyBits / 128) * 100) + "%";
    bar.style.background = meterColor(result.entropyBits);
    genHistory.unshift(result.password);
    if (genHistory.length > 20) genHistory.pop();
    renderHistory();
  }

  $("gen-regen").addEventListener("click", regeneratePassword);
  $("gen-copy").addEventListener("click", (e) => {
    if (currentPassword) copyWithFeedback(currentPassword, $("gen-feedback"), e.currentTarget);
  });
  $("gen-length").addEventListener("input", () => {
    $("gen-length-value").textContent = $("gen-length").value;
  });
  $("gen-length").addEventListener("change", regeneratePassword);
  for (const id of ["gen-upper", "gen-lower", "gen-digits", "gen-symbols", "gen-ambiguous"]) {
    $(id).addEventListener("change", regeneratePassword);
  }
  $("gen-history-clear").addEventListener("click", () => {
    genHistory.length = 0;
    renderHistory();
    flashFeedback($("gen-feedback"), "History cleared.");
  });

  /* ---------- Strength checker ---------- */
  function renderStrength() {
    const pw = $("strength-input").value;
    const result = analyzePassword(pw);
    $("strength-score").textContent = result.score + " / 100";
    $("strength-label").textContent = result.label;
    $("strength-length").textContent = pw.length;
    $("strength-entropy").textContent = pw ? Math.round(result.entropyBits) + " bits" : "—";
    $("strength-crack").textContent = pw ? formatCrackTime(result.crackSeconds) : "—";
    const bar = $("strength-bar");
    bar.style.width = result.score + "%";
    bar.style.background = meterColor(result.entropyBits);

    const checksList = $("strength-checks");
    checksList.innerHTML = "";
    const checks = pw ? result.checks : [{ pass: false, text: "Start typing to run the checks." }];
    for (const check of checks) {
      const li = document.createElement("li");
      li.className = check.pass ? "pass" : "fail";
      li.textContent = check.text;
      checksList.appendChild(li);
    }
    const suggestionsList = $("strength-suggestions");
    suggestionsList.innerHTML = "";
    const suggestions = pw ? result.suggestions : ["Start typing to get tailored suggestions."];
    for (const suggestion of suggestions) {
      const li = document.createElement("li");
      li.textContent = suggestion;
      suggestionsList.appendChild(li);
    }
  }
  $("strength-input").addEventListener("input", renderStrength);
  $("strength-toggle").addEventListener("click", () => {
    const input = $("strength-input");
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    $("strength-toggle").textContent = show ? "Hide" : "Show";
    $("strength-toggle").setAttribute("aria-pressed", String(show));
    input.focus();
  });

  /* ---------- Passphrase generator ---------- */
  let currentPassphrase = "";
  function regeneratePassphrase() {
    const count = Number($("phrase-count").value);
    $("phrase-count-value").textContent = count;
    const result = generatePassphrase(
      count,
      $("phrase-separator").value,
      $("phrase-capitalize").checked,
      $("phrase-number").checked
    );
    currentPassphrase = result.phrase;
    $("phrase-output").textContent = result.phrase;
    $("phrase-entropy").textContent = Math.round(result.entropyBits) + " bits";
  }
  $("phrase-wordlist-size").textContent = WORDLIST.length;
  $("phrase-regen").addEventListener("click", regeneratePassphrase);
  $("phrase-copy").addEventListener("click", (e) => {
    if (currentPassphrase) copyWithFeedback(currentPassphrase, $("phrase-feedback"), e.currentTarget);
  });
  $("phrase-count").addEventListener("input", () => {
    $("phrase-count-value").textContent = $("phrase-count").value;
  });
  $("phrase-count").addEventListener("change", regeneratePassphrase);
  for (const id of ["phrase-separator", "phrase-capitalize", "phrase-number"]) {
    $(id).addEventListener("change", regeneratePassphrase);
  }

  /* ---------- QR code generator ---------- */
  function renderQR() {
    const text = $("qr-input").value;
    const byteCount = new TextEncoder().encode(text).length;
    $("qr-bytes").textContent = byteCount;
    const requestedSize = Number($("qr-size").value);
    $("qr-size-value").textContent = requestedSize + " px";
    const canvas = $("qr-canvas");
    const error = $("qr-error");
    const downloadBtn = $("qr-download");
    const copyBtn = $("qr-copy");

    if (!text) {
      error.hidden = false;
      error.textContent = "Type some text or a URL to generate a QR code.";
      $("qr-meta").textContent = "";
      downloadBtn.disabled = true;
      copyBtn.disabled = true;
      const ctx = canvas.getContext("2d");
      ctx.fillStyle = "#ffffff";
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      return;
    }
    const qr = encodeQR(text);
    if (!qr) {
      error.hidden = false;
      error.textContent = `Too long: ${byteCount} bytes exceeds the 213-byte capacity of version 10 at error-correction level M. Shorten the text.`;
      $("qr-meta").textContent = "";
      downloadBtn.disabled = true;
      copyBtn.disabled = true;
      return;
    }
    error.hidden = true;
    downloadBtn.disabled = false;
    copyBtn.disabled = false;

    const quietZone = 4;
    const totalModules = qr.size + quietZone * 2;
    const scale = Math.max(1, Math.floor(requestedSize / totalModules));
    const pixels = scale * totalModules;
    canvas.width = pixels;
    canvas.height = pixels;
    const ctx = canvas.getContext("2d");
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, pixels, pixels);
    ctx.fillStyle = $("qr-fg").value;
    for (let y = 0; y < qr.size; y++) {
      for (let x = 0; x < qr.size; x++) {
        if (qr.modules[y][x]) {
          ctx.fillRect((x + quietZone) * scale, (y + quietZone) * scale, scale, scale);
        }
      }
    }
    $("qr-meta").textContent =
      `Version ${qr.version} · ${qr.size}×${qr.size} modules · mask ${qr.mask} · ` +
      `byte mode, error correction M · image ${pixels}×${pixels} px`;
  }
  for (const id of ["qr-input", "qr-size", "qr-fg"]) {
    $(id).addEventListener("input", renderQR);
    $(id).addEventListener("change", renderQR);
  }
  $("qr-download").addEventListener("click", () => {
    const link = document.createElement("a");
    link.download = "vaultkit-qr.png";
    link.href = $("qr-canvas").toDataURL("image/png");
    link.click();
    flashFeedback($("qr-feedback"), "PNG downloaded.");
  });
  $("qr-copy").addEventListener("click", async (e) => {
    const button = e.currentTarget;
    try {
      const blob = await new Promise((resolve) => $("qr-canvas").toBlob(resolve, "image/png"));
      await navigator.clipboard.write([new ClipboardItem({ "image/png": blob })]);
      flashFeedback($("qr-feedback"), "QR image copied to clipboard.");
      const original = button.textContent;
      button.textContent = "Copied ✓";
      setTimeout(() => { button.textContent = original; }, 1600);
    } catch (err) {
      flashFeedback($("qr-feedback"), "Copying images is not supported in this browser — use Download PNG instead.");
    }
  });

  /* ---------- Hash tool ---------- */
  let hashRequest = 0;
  async function renderHashes() {
    const text = $("hash-input").value;
    const request = ++hashRequest;
    if (!text) {
      $("hash-sha256").textContent = "—";
      $("hash-sha1").textContent = "—";
      return;
    }
    const [sha256, sha1] = await Promise.all([
      hashText("SHA-256", text),
      hashText("SHA-1", text)
    ]);
    if (request !== hashRequest) return; // a newer keystroke superseded us
    $("hash-sha256").textContent = sha256;
    $("hash-sha1").textContent = sha1;
  }
  $("hash-input").addEventListener("input", renderHashes);
  $("hash-copy-256").addEventListener("click", (e) => {
    const value = $("hash-sha256").textContent;
    if (value !== "—") copyWithFeedback(value, $("hash-feedback"), e.currentTarget);
  });
  $("hash-copy-1").addEventListener("click", (e) => {
    const value = $("hash-sha1").textContent;
    if (value !== "—") copyWithFeedback(value, $("hash-feedback"), e.currentTarget);
  });

  function renderCompare() {
    const a = normalizeHash($("hash-compare-a").value);
    const b = normalizeHash($("hash-compare-b").value);
    const result = $("hash-compare-result");
    result.classList.remove("match", "mismatch");
    if (!a || !b) {
      result.textContent = "Paste two hashes to compare them (case and surrounding spaces are ignored).";
    } else if (a === b) {
      result.textContent = "✓ Match — the two hashes are identical.";
      result.classList.add("match");
    } else {
      result.textContent = "✗ No match — the two hashes differ" +
        (a.length !== b.length ? ` (different lengths: ${a.length} vs ${b.length} characters).` : ".");
      result.classList.add("mismatch");
    }
  }
  $("hash-compare-a").addEventListener("input", renderCompare);
  $("hash-compare-b").addEventListener("input", renderCompare);

  /* ---------- Initial state ---------- */
  regeneratePassword();
  renderStrength();
  regeneratePassphrase();
  renderQR();
  renderHashes();
  renderCompare();
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    WORDLIST, buildPool, generatePassword, analyzePassword, formatCrackTime,
    generatePassphrase, encodeQR, qrByteCapacity, qrFormatBits, qrVersionBits,
    reedSolomonEc, normalizeHash, qrBlankMatrix, QR_EC_TABLE_M, QR_MASK_FUNCTIONS
  };
}
