const MAX_SAFE_PATTERN_LEN = 128;
const MAX_SAFE_PATTERN_TOKENS = 64;
const MAX_SAFE_QUANTIFIER_BOUND = 256;
const MAX_SAFE_ALT_BRANCHES = 8;

type CharSet = {
  ascii: Uint8Array; // 128 entries: 1 if char code is matched
  nonAscii: boolean; // conservative flag for any code point >= 128
};

function makeCharSet(fill = 0, nonAscii = false): CharSet {
  const ascii = new Uint8Array(128);
  if (fill) ascii.fill(1);
  return { ascii, nonAscii };
}

function csAddChar(cs: CharSet, ch: string): void {
  const code = ch.charCodeAt(0);
  if (code < 128) cs.ascii[code] = 1;
  else cs.nonAscii = true;
}

function csAddRange(cs: CharSet, start: string, end: string): boolean {
  const a = start.charCodeAt(0);
  const b = end.charCodeAt(0);
  if (a > b) return false;
  const hi = Math.min(b, 127);
  for (let c = a; c <= hi; c++) {
    cs.ascii[c] = 1;
  }
  if (b >= 128) cs.nonAscii = true;
  return true;
}

function csUnion(a: CharSet, b: CharSet): CharSet {
  const out = makeCharSet(0, a.nonAscii || b.nonAscii);
  for (let i = 0; i < 128; i++) {
    out.ascii[i] = a.ascii[i]! | b.ascii[i]!;
  }
  return out;
}

function csNegate(cs: CharSet): CharSet {
  const out = makeCharSet(0, true); // conservative: negated classes may match non-ASCII
  for (let i = 0; i < 128; i++) {
    out.ascii[i] = cs.ascii[i]! ? 0 : 1;
  }
  return out;
}

function csIntersects(a: CharSet, b: CharSet): boolean {
  if (a.nonAscii && b.nonAscii) return true;
  for (let i = 0; i < 128; i++) {
    if (a.ascii[i]! && b.ascii[i]!) return true;
  }
  return false;
}

function csShorthand(code: string): CharSet | null {
  if (code === "d") {
    const cs = makeCharSet();
    csAddRange(cs, "0", "9");
    return cs;
  }
  if (code === "w") {
    const cs = makeCharSet();
    csAddRange(cs, "0", "9");
    csAddRange(cs, "A", "Z");
    csAddRange(cs, "a", "z");
    csAddChar(cs, "_");
    return cs;
  }
  if (code === "s") {
    const cs = makeCharSet(0, true); // Unicode whitespace exists >= 128
    for (const c of [" ", "\t", "\n", "\r", "\f", "\v"]) csAddChar(cs, c);
    return cs;
  }
  if (code === "D") return csNegate(csShorthand("d")!);
  if (code === "W") return csNegate(csShorthand("w")!);
  if (code === "S") return csNegate(csShorthand("s")!);
  return null;
}

function csDot(): CharSet {
  const cs = makeCharSet(1, true);
  cs.ascii[10] = 0; // \n
  cs.ascii[13] = 0; // \r
  return cs;
}

const ALLOWED_ESCAPED_LITERALS = new Set([
  ".", "-", "/", "\\", "+", "*", "?", "(", ")", "[", "]", "{", "}", "^", "$", "|",
]);

function parseBoundedQuantifier(
  src: string,
  pos: number
): { min: number; max: number; nextPos: number } | null {
  const ch = src[pos];
  if (ch === "?") return { min: 0, max: 1, nextPos: pos + 1 };
  if (ch === "*") return { min: 0, max: Infinity, nextPos: pos + 1 };
  if (ch === "+") return { min: 1, max: Infinity, nextPos: pos + 1 };
  if (ch === "{") {
    const close = src.indexOf("}", pos + 1);
    if (close === -1) return null;
    const body = src.slice(pos + 1, close);
    const m = body.match(/^(\d{1,4})(?:,(\d{0,4}))?$/);
    if (!m) return null;
    const min = Number.parseInt(m[1]!, 10);
    if (!Number.isSafeInteger(min) || min > MAX_SAFE_QUANTIFIER_BOUND) return null;
    if (m[2] === undefined) {
      return { min, max: min, nextPos: close + 1 };
    }
    if (m[2] === "") {
      return { min, max: Infinity, nextPos: close + 1 };
    }
    const max = Number.parseInt(m[2], 10);
    if (!Number.isSafeInteger(max) || max < min || max > MAX_SAFE_QUANTIFIER_BOUND) return null;
    return { min, max, nextPos: close + 1 };
  }
  return null;
}

function parseCharClassAtom(src: string, start: number): { cs: CharSet; nextPos: number } | null {
  let pos = start + 1; // skip '['
  if (pos >= src.length) return null;
  let negated = false;
  if (src[pos] === "^") {
    negated = true;
    pos += 1;
  }
  let cs = makeCharSet();
  let hasMember = false;

  const readUnit = (): { kind: "char"; ch: string } | { kind: "set"; set: CharSet } | null => {
    if (pos >= src.length) return null;
    const c = src[pos]!;
    if (c === "\\") {
      if (pos + 1 >= src.length) return null;
      const esc = src[pos + 1]!;
      pos += 2;
      const sh = csShorthand(esc);
      if (sh) return { kind: "set", set: sh };
      if (ALLOWED_ESCAPED_LITERALS.has(esc)) return { kind: "char", ch: esc };
      return null;
    }
    if (c === "[") return null;
    pos += 1;
    return { kind: "char", ch: c };
  };

  while (pos < src.length && src[pos] !== "]") {
    const first = readUnit();
    if (!first) return null;
    hasMember = true;
    if (first.kind === "set") {
      cs = csUnion(cs, first.set);
      continue;
    }
    if (pos < src.length && src[pos] === "-" && pos + 1 < src.length && src[pos + 1] !== "]") {
      pos += 1; // consume '-'
      const second = readUnit();
      if (!second || second.kind !== "char") return null;
      if (!csAddRange(cs, first.ch, second.ch)) return null;
    } else {
      csAddChar(cs, first.ch);
    }
  }
  if (!hasMember || pos >= src.length || src[pos] !== "]") return null;
  return { cs: negated ? csNegate(cs) : cs, nextPos: pos + 1 };
}

type PatternAtom = { cs: CharSet; min: number; max: number };

function validateSafeBranch(branch: string, requireAnchorForVariable: boolean): boolean {
  if (!branch) return false;
  let pos = 0;
  let end = branch.length;
  let anchoredStart = false;
  if (branch[pos] === "^") {
    anchoredStart = true;
    pos += 1;
  }
  if (end > pos && branch[end - 1] === "$" && (end - 2 < pos || branch[end - 2] !== "\\")) {
    end -= 1;
  }

  const atoms: PatternAtom[] = [];
  let hasVariable = false;

  while (pos < end) {
    if (atoms.length >= MAX_SAFE_PATTERN_TOKENS) return false;
    const ch = branch[pos]!;
    // Reject groups, alternations, anchors inside branches, and stray quantifiers/brackets.
    if (ch === "(" || ch === ")" || ch === "|" || ch === "^" || ch === "$" || ch === "]" || ch === "}") {
      return false;
    }
    if (ch === "+" || ch === "*" || ch === "?" || ch === "{") {
      return false;
    }

    let cs: CharSet;
    if (ch === "\\") {
      if (pos + 1 >= end) return false;
      const esc = branch[pos + 1]!;
      pos += 2;
      const sh = csShorthand(esc);
      if (sh) {
        cs = sh;
      } else if (ALLOWED_ESCAPED_LITERALS.has(esc)) {
        cs = makeCharSet();
        csAddChar(cs, esc);
      } else {
        // Rejects backreferences (\1..\9), \b, \x, \u, \p, etc. outside the bounded grammar.
        return false;
      }
    } else if (ch === "[") {
      const parsed = parseCharClassAtom(branch.slice(0, end), pos);
      if (!parsed) return false;
      cs = parsed.cs;
      pos = parsed.nextPos;
    } else if (ch === ".") {
      cs = csDot();
      pos += 1;
    } else {
      cs = makeCharSet();
      csAddChar(cs, ch);
      pos += 1;
    }

    let min = 1;
    let max = 1;
    if (pos < end && (branch[pos] === "?" || branch[pos] === "*" || branch[pos] === "+" || branch[pos] === "{")) {
      const q = parseBoundedQuantifier(branch.slice(0, end), pos);
      if (!q) return false;
      // Reject lazy/possessive modifiers like +? or *+ outside the grammar.
      if (q.nextPos < end && (branch[q.nextPos] === "?" || branch[q.nextPos] === "+")) {
        return false;
      }
      min = q.min;
      max = q.max;
      pos = q.nextPos;
    }
    if (min !== max) hasVariable = true;
    atoms.push({ cs, min, max });
  }

  // Unanchored variable-length patterns can trigger O(n^2) re-scanning on non-matching input.
  if (requireAnchorForVariable && hasVariable && !anchoredStart) {
    return false;
  }

  // Provable LL(1) disjointness check: every variably-quantified atom must be disjoint
  // from every reachable following atom up to and including the first mandatory barrier.
  for (let i = 0; i < atoms.length; i++) {
    const cur = atoms[i]!;
    if (cur.min === cur.max) continue;
    for (let j = i + 1; j < atoms.length; j++) {
      const next = atoms[j]!;
      if (csIntersects(cur.cs, next.cs)) {
        return false;
      }
      if (next.min >= 1) {
        break;
      }
    }
  }
  return true;
}

/**
 * Provably bounded safe pattern grammar (BSPG) validator replacing heuristics (FA-H3).
 * Accepts strictly:
 *   1. A single sequence of literals, simple escapes, `.`, `[...]` classes, and single-atom
 *      quantifiers (no groups, no backreferences, no lookarounds, bounded length/tokens/bounds).
 *   2. An anchored top-level alternation `^(B1|B2|...|Bk)$` (max 8 branches, no nesting).
 * Variable-length quantifiers require `^` anchoring and LL(1) character-set disjointness up
 * to the next mandatory barrier, guaranteeing linear-time matching with zero polynomial or
 * exponential backtracking.
 */
export function isSafeRegexPattern(pattern: string): boolean {
  if (typeof pattern !== "string" || !pattern || pattern.length > MAX_SAFE_PATTERN_LEN) {
    return false;
  }

  if (pattern.startsWith("^(") && pattern.endsWith(")$")) {
    const inner = pattern.slice(2, -2);
    if (!inner || inner.startsWith("?")) return false;
    const branches = inner.split("|");
    if (branches.length < 2 || branches.length > MAX_SAFE_ALT_BRANCHES) return false;
    for (const b of branches) {
      if (!validateSafeBranch(`^${b}$`, true)) return false;
    }
  } else {
    if (!validateSafeBranch(pattern, true)) return false;
  }

  try {
    new RegExp(pattern);
    return true;
  } catch {
    return false;
  }
}
