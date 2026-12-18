//! `regex-explosion`: find regexes whose lazy DFA explodes on bundle-shaped
//! text — the pathological shape — without timing anything.
//!
//! A regex is pathological when its automaton needs a new DFA state for
//! nearly every input position: typically a counted repetition over a wide
//! class that begins at a frequent byte (`[\\/][^\r\n]{1,120}`,
//! `>\s*[^\n]{0,120}`), so each occurrence of that byte opens another
//! overlapping counter and the state is the set of all live counters. On a
//! real bundle the production lazy DFA then fills and clears its cache
//! over and over, gives up, and falls back to the PikeVM at 20–100 ms per
//! MB — against ~0.05 ms for a well-formed rule (npm corpus: 37
//! such patterns were 39% of a 10 MB bundle's trait time).
//!
//! Whether that happens depends on how often the opening byte occurs, so
//! the probe runs each pattern over a fixed, deterministic haystack with a
//! real bundle's byte mix — minified-JavaScript-like statements with paths,
//! URLs, regex literals, markup and shell lines — using the production
//! engine's lazy DFA and cache size, and reads the engine's own counters:
//! bytes of DFA state built, cache clears, give-up. A well-formed pattern
//! leaves a few KB of state (median 3 KB over the 25,000-pattern corpus,
//! 99th percentile 129 KB); a pathological one leaves hundreds of KB to the
//! full megabyte or gives up. No timers: the verdict is the same on every
//! machine and in every build profile. Cost ≈ 0.3 ms per pattern.
//!
//! It deliberately does not say whether a pattern is *expensive* in
//! practice — a pathological regex whose gate atom never occurs costs
//! nothing — only that it explodes whenever its atom does occur.

use super::rule_regexes::{RuleRegex, rule_regexes};
use crate::composite_rules::{CompositeTrait, TraitDefinition};
use rayon::prelude::*;
use regex_automata::hybrid::dfa::DFA;
use regex_automata::{Anchored, Input, MatchErrorKind};
use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::Instant;

/// Haystack length. Explosions show within a few KB; 128 KB keeps the
/// whole corpus under half a second on a workstation.
pub(crate) const HAYSTACK_BYTES: usize = 3 * LEG_BYTES;

/// The haystack is scanned in three equal legs over one DFA cache: two to
/// warm the automaton up (a bounded one, however large, plateaus by then —
/// two 120-wide counters multiply to ~14,000 states and are all built
/// within 128 KB), the third to see whether it is still growing.
pub(crate) const LEG_BYTES: usize = 64 << 10;

/// State growth over the last leg at or above which a pattern is
/// pathological: half a byte of new DFA state per input byte after 128 KB
/// of warm-up means the automaton is still minting a state for most
/// positions — unbounded growth, which on a real bundle fills the cache,
/// clears it repeatedly and ends in the PikeVM. A bounded automaton
/// plateaus during warm-up and adds nothing. Swept over the trait corpus:
/// last-leg growth median 0, p90 0, p99 22 KB; the patterns
/// that give up on real 10 MB bundles add 100 KB to a full megabyte.
pub(crate) const GROWTH_BYTES_LIMIT: usize = LEG_BYTES / 2;

// ---------------------------------------------------------------- haystack

/// xorshift64: deterministic, dependency-free.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn pick<'a>(&mut self, xs: &[&'a str]) -> &'a str {
        xs[self.below(xs.len())]
    }
}

const IDENTS: &[&str] = &[
    "a",
    "b",
    "c",
    "e",
    "t",
    "n",
    "r",
    "i",
    "o",
    "s",
    "u",
    "l",
    "p",
    "f",
    "d",
    "h",
    "m",
    "v",
    "x",
    "y",
    "w",
    "k",
    "g",
    "el",
    "fn",
    "cb",
    "ctx",
    "opts",
    "res",
    "req",
    "err",
    "data",
    "val",
    "key",
    "obj",
    "arr",
    "str",
    "num",
    "len",
    "self",
    "that",
    "node",
    "child",
    "parent",
    "root",
    "item",
    "list",
    "map",
    "set",
    "buf",
    "out",
    "tmp",
    "ret",
    "config",
    "module",
    "exports",
    "require",
    "define",
    "window",
    "document",
    "navigator",
    "location",
    "process",
    "global",
    "Buffer",
    "Promise",
    "Object",
    "Array",
    "String",
    "Number",
    "Math",
    "JSON",
    "Date",
    "console",
    "exec",
    "spawn",
    "child_process",
    "fs",
    "path",
    "http",
    "https",
    "url",
    "crypto",
    "zlib",
];
const METHODS: &[&str] = &[
    "get",
    "set",
    "push",
    "pop",
    "map",
    "filter",
    "reduce",
    "forEach",
    "then",
    "catch",
    "call",
    "apply",
    "bind",
    "test",
    "exec",
    "match",
    "replace",
    "split",
    "join",
    "slice",
    "indexOf",
    "charCodeAt",
    "fromCharCode",
    "toString",
    "parse",
    "stringify",
    "resolve",
    "reject",
    "on",
    "emit",
    "write",
    "read",
    "open",
    "close",
    "createElement",
    "appendChild",
    "addEventListener",
    "click",
    "focus",
    "getFullYear",
    "getTime",
];
const PATHS: &[&str] = &[
    "/usr/local/bin/",
    "/usr/bin/",
    "/tmp/",
    "/var/tmp/",
    "/dev/shm/",
    "/etc/",
    "/home/",
    "./src/",
    "../lib/",
    "C:\\\\Users\\\\",
    "C:\\\\Windows\\\\System32\\\\",
    "%APPDATA%\\\\",
    "/run/",
    "/mnt/",
    "/opt/",
    "node_modules/",
];
const EXTS: &[&str] = &[
    "js", "json", "ts", "exe", "dll", "vmx", "sh", "py", "txt", "png", "css", "html", "wasm",
    "node", "bin", "zip", "gz",
];
const URLS: &[&str] = &["https://", "http://", "wss://", "ftp://"];
const HOSTS: &[&str] = &[
    "example.com",
    "cdn.jsdelivr.net",
    "api.github.com",
    "localhost:3000",
    "127.0.0.1:8080",
    "raw.githubusercontent.com",
];
const WORDS: &[&str] = &[
    "source code",
    "password",
    "token",
    "secret",
    "bot",
    "crawler",
    "spider",
    "hdmi",
    "proxy",
    "socks5",
    "install",
    "update",
    "download",
    "upload",
    "payload",
    "session",
    "admin",
    "user",
    "login",
    "cookie",
];
const HEX: &[&str] = &[
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f",
];

fn hex_run(r: &mut Rng, out: &mut String, n: usize) {
    for _ in 0..n {
        out.push_str(r.pick(HEX));
    }
}

fn string_lit(r: &mut Rng, out: &mut String) {
    let q = r.pick(&["\"", "'", "`"]);
    out.push_str(q);
    match r.below(10) {
        0..=2 => {
            out.push_str(r.pick(PATHS));
            out.push_str(r.pick(IDENTS));
            out.push('.');
            out.push_str(r.pick(EXTS));
        }
        3..=4 => {
            out.push_str(r.pick(URLS));
            out.push_str(r.pick(HOSTS));
            out.push('/');
            out.push_str(r.pick(IDENTS));
            out.push('/');
            out.push_str(r.pick(IDENTS));
            out.push('?');
            out.push_str(r.pick(IDENTS));
            out.push('=');
            out.push_str(&r.below(1000).to_string());
            out.push('&');
            out.push_str(r.pick(IDENTS));
            out.push('=');
            out.push_str(r.pick(IDENTS));
        }
        5 => out.push_str(r.pick(WORDS)),
        6 => {
            let tag = r.pick(IDENTS);
            out.push('<');
            out.push_str(tag);
            out.push(' ');
            out.push_str(r.pick(IDENTS));
            out.push_str("=\"");
            out.push_str(r.pick(IDENTS));
            out.push_str("\">");
            out.push_str(r.pick(IDENTS));
            out.push_str("</");
            out.push_str(tag);
            out.push('>');
        }
        7 => {
            let n = 8 + r.below(40);
            hex_run(r, out, n);
        }
        _ => {
            let n = 1 + r.below(6);
            for i in 0..n {
                if i > 0 {
                    out.push(' ');
                }
                out.push_str(r.pick(IDENTS));
            }
        }
    }
    out.push_str(q);
}

fn expr(r: &mut Rng, out: &mut String, depth: usize) {
    match r.below(16) {
        0..=3 => {
            out.push_str(r.pick(IDENTS));
            out.push('.');
            out.push_str(r.pick(METHODS));
            out.push('(');
            if depth < 2 {
                expr(r, out, depth + 1);
            } else {
                out.push_str(r.pick(IDENTS));
            }
            out.push(')');
        }
        4..=5 => {
            out.push_str(r.pick(IDENTS));
            out.push('[');
            if r.below(2) == 0 {
                out.push_str(r.pick(IDENTS));
            } else {
                out.push_str(&r.below(100).to_string());
            }
            out.push(']');
        }
        6..=7 => string_lit(r, out),
        8 => {
            out.push('{');
            let n = 1 + r.below(4);
            for i in 0..n {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(r.pick(IDENTS));
                out.push(':');
                if r.below(2) == 0 {
                    out.push_str(r.pick(IDENTS));
                } else {
                    out.push_str(&r.below(50).to_string());
                }
            }
            out.push('}');
        }
        9 => {
            out.push('[');
            let n = r.below(5);
            for i in 0..n {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(r.pick(IDENTS));
            }
            out.push(']');
        }
        10 => {
            out.push('/');
            out.push_str(r.pick(IDENTS));
            out.push_str(r.pick(&["\\d+", "[a-z]+", ".*", "\\s*", ""]));
            out.push('/');
            out.push_str(r.pick(&["", "g", "i", "gi"]));
        }
        11 => {
            out.push_str(r.pick(IDENTS));
            out.push_str(r.pick(&[">>", "<<", ">>>", "&", "|", "^"]));
            out.push_str(&r.below(32).to_string());
        }
        12 => {
            out.push('(');
            out.push_str(r.pick(IDENTS));
            out.push_str(")=>");
            out.push_str(r.pick(IDENTS));
        }
        13 => {
            out.push_str("0x");
            let n = 1 + r.below(6);
            hex_run(r, out, n);
        }
        14 => {
            out.push_str(r.pick(IDENTS));
            out.push_str(r.pick(&["===", "!==", "==", "<", ">", "&&", "||", "+", "-", "*"]));
            out.push_str(r.pick(IDENTS));
        }
        _ => out.push_str(r.pick(IDENTS)),
    }
}

fn statement(r: &mut Rng, out: &mut String) {
    match r.below(12) {
        0..=3 => {
            out.push_str("var ");
            out.push_str(r.pick(IDENTS));
            out.push('=');
            expr(r, out, 0);
            out.push(';');
        }
        4..=5 => {
            out.push_str("if(");
            expr(r, out, 0);
            out.push_str("){");
            out.push_str(r.pick(IDENTS));
            out.push('=');
            expr(r, out, 0);
            out.push('}');
        }
        6 => {
            out.push_str("function ");
            out.push_str(r.pick(IDENTS));
            out.push('(');
            let n = r.below(4);
            for i in 0..n {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(r.pick(IDENTS));
            }
            out.push_str("){return ");
            expr(r, out, 0);
            out.push('}');
        }
        7 => {
            let v = r.pick(IDENTS);
            out.push_str("for(var ");
            out.push_str(v);
            out.push_str("=0;");
            out.push_str(v);
            out.push('<');
            out.push_str(r.pick(IDENTS));
            out.push_str(".length;");
            out.push_str(v);
            out.push_str("++){");
            expr(r, out, 0);
            out.push('}');
        }
        8 => {
            out.push_str(r.pick(IDENTS));
            out.push('.');
            out.push_str(r.pick(METHODS));
            out.push('=');
            expr(r, out, 0);
            out.push(';');
        }
        9 => {
            out.push_str("return ");
            expr(r, out, 0);
            out.push(',');
            expr(r, out, 0);
            out.push(';');
        }
        10 => {
            out.push_str(r.pick(IDENTS));
            out.push('(');
            expr(r, out, 0);
            out.push(',');
            expr(r, out, 0);
            out.push_str(");");
        }
        _ => {
            out.push_str("// ");
            let n = 3 + r.below(8);
            for i in 0..n {
                if i > 0 {
                    out.push(' ');
                }
                out.push_str(r.pick(IDENTS));
            }
        }
    }
}

fn shell_line(r: &mut Rng, out: &mut String) {
    match r.below(8) {
        0..=1 => {
            out.push_str("curl -o ");
            out.push_str(r.pick(PATHS));
            out.push_str(r.pick(IDENTS));
            out.push(' ');
            out.push_str(r.pick(URLS));
            out.push_str(r.pick(HOSTS));
            out.push('/');
            out.push_str(r.pick(IDENTS));
        }
        2..=3 => {
            out.push_str("echo ");
            out.push_str(r.pick(IDENTS));
            out.push_str(" > ");
            out.push_str(r.pick(PATHS));
            out.push_str(r.pick(IDENTS));
            out.push_str("; chmod +x ");
            out.push_str(r.pick(PATHS));
            out.push_str(r.pick(IDENTS));
        }
        4 => {
            out.push_str("cp ");
            out.push_str(r.pick(PATHS));
            out.push_str(r.pick(IDENTS));
            out.push(' ');
            out.push_str(r.pick(PATHS));
            out.push('.');
            out.push_str(r.pick(IDENTS));
        }
        5 => {
            out.push_str("export ");
            out.push_str(&r.pick(IDENTS).to_ascii_uppercase());
            out.push('=');
            out.push_str(r.pick(IDENTS));
            out.push(':');
            out.push_str(r.pick(PATHS));
        }
        6 => {
            out.push_str("if [ -f ");
            out.push_str(r.pick(PATHS));
            out.push_str(r.pick(IDENTS));
            out.push_str(" ]; then ");
            out.push_str(r.pick(IDENTS));
            out.push(' ');
            out.push_str(r.pick(IDENTS));
            out.push_str("; fi");
        }
        _ => {
            out.push_str("wget -O ");
            out.push_str(r.pick(PATHS));
            out.push_str(r.pick(IDENTS));
            out.push(' ');
            out.push_str(r.pick(URLS));
            out.push_str(r.pick(HOSTS));
        }
    }
}

/// The haystack: exactly `size` bytes, identical on every host. Three in
/// four lines are minified-length (200–6,200 bytes) JavaScript-like
/// statements; one block in ten is shell-style short lines.
pub(crate) fn synthetic_bundle(size: usize) -> Vec<u8> {
    let mut r = Rng(0x9E37_79B9_7F4A_7C15);
    let mut out = String::with_capacity(size + 8192);
    while out.len() < size {
        let target = if r.below(4) == 0 {
            20 + r.below(120)
        } else {
            200 + r.below(6000)
        };
        let start = out.len();
        if r.below(10) == 0 {
            while out.len() - start < target {
                shell_line(&mut r, &mut out);
                out.push('\n');
            }
        } else {
            while out.len() - start < target {
                statement(&mut r, &mut out);
            }
            out.push('\n');
        }
    }
    out.truncate(size);
    out.into_bytes()
}

fn haystack() -> &'static [u8] {
    static H: OnceLock<Vec<u8>> = OnceLock::new();
    H.get_or_init(|| synthetic_bundle(HAYSTACK_BYTES))
}

fn haystack_lower() -> &'static [u8] {
    static H: OnceLock<Vec<u8>> = OnceLock::new();
    H.get_or_init(|| haystack().to_ascii_lowercase())
}

/// Compact 2-byte exact + 3-byte Bloom bitset over the fixed probe haystack.
/// Rejects absent literal prefixes in ~2 ns instead of scanning 192 KiB with
/// `memmem::find` for each of the ~50k validator candidates.
struct HaystackGrams {
    bigrams: Box<[u64; 1024]>,
    trigrams: Box<[u64; 1024]>,
}

impl HaystackGrams {
    fn of(bytes: &[u8]) -> Self {
        let mut bigrams = Box::new([0u64; 1024]);
        let mut trigrams = Box::new([0u64; 1024]);
        for w in bytes.windows(2) {
            let idx = (usize::from(w[0]) << 8) | usize::from(w[1]);
            bigrams[idx >> 6] |= 1u64 << (idx & 63);
        }
        for w in bytes.windows(3) {
            let idx = Self::trigram_idx(w[0], w[1], w[2]);
            trigrams[idx >> 6] |= 1u64 << (idx & 63);
        }
        Self { bigrams, trigrams }
    }

    #[inline]
    fn trigram_idx(a: u8, b: u8, c: u8) -> usize {
        let h = u32::from(a)
            .wrapping_mul(257)
            .wrapping_add(u32::from(b).wrapping_mul(65_537))
            .wrapping_add(u32::from(c).wrapping_mul(16_777_259));
        ((h ^ (h >> 16)) & 0xFFFF) as usize
    }

    #[inline]
    fn may_contain(&self, needle: &[u8]) -> bool {
        if needle.len() < 2 {
            return true;
        }
        for w in needle.windows(2) {
            let idx = (usize::from(w[0]) << 8) | usize::from(w[1]);
            if self.bigrams[idx >> 6] & (1u64 << (idx & 63)) == 0 {
                return false;
            }
        }
        for w in needle.windows(3) {
            let idx = Self::trigram_idx(w[0], w[1], w[2]);
            if self.trigrams[idx >> 6] & (1u64 << (idx & 63)) == 0 {
                return false;
            }
        }
        true
    }
}

fn haystack_grams() -> &'static HaystackGrams {
    static G: OnceLock<HaystackGrams> = OnceLock::new();
    G.get_or_init(|| HaystackGrams::of(haystack()))
}

fn haystack_lower_grams() -> &'static HaystackGrams {
    static G: OnceLock<HaystackGrams> = OnceLock::new();
    G.get_or_init(|| HaystackGrams::of(haystack_lower()))
}

/// Enumerate bounded leading ASCII literal prefixes `(bytes, case_folded)` of `hir`.
///
/// Every match of `hir` must begin with at least one returned prefix (after any
/// zero-width assertions such as `^`, `\b`, `\A`). Handles nested alternations
/// (`\b(foo|bar)`), small character classes (`["']`), and optional short tokens
/// (`https?://...`) up to `MAX_PREFIXES`, stopping each prefix at `MAX_LEN` bytes.
fn extract_leading_prefixes(hir: &regex_syntax::hir::Hir) -> Vec<(Vec<u8>, bool)> {
    use regex_syntax::hir::{Class, Hir, HirKind};
    const MAX_PREFIXES: usize = 48;
    const MAX_LEN: usize = 24;

    fn append_byte(prefixes: &mut [(Vec<u8>, bool)], b: u8, ci: bool) {
        for (buf, folded) in prefixes.iter_mut() {
            if buf.len() >= MAX_LEN {
                continue;
            }
            if ci && !*folded {
                for existing in buf.iter_mut() {
                    *existing = existing.to_ascii_lowercase();
                }
                *folded = true;
            }
            buf.push(if *folded { b.to_ascii_lowercase() } else { b });
        }
    }

    fn step(hir: &Hir, prefixes: Vec<(Vec<u8>, bool)>) -> (Vec<(Vec<u8>, bool)>, bool) {
        if prefixes.is_empty() || prefixes.iter().all(|(b, _)| b.len() >= MAX_LEN) {
            return (prefixes, false);
        }
        match hir.kind() {
            HirKind::Empty => (prefixes, true),
            HirKind::Look(_) => {
                let all_empty = prefixes.iter().all(|(b, _)| b.is_empty());
                (prefixes, all_empty)
            }
            HirKind::Literal(lit) => {
                let mut cur = prefixes;
                for &b in lit.0.iter() {
                    if !b.is_ascii() {
                        return (cur, false);
                    }
                    append_byte(&mut cur, b, false);
                }
                (cur, true)
            }
            HirKind::Class(Class::Bytes(cls)) => {
                let ranges = cls.ranges();
                if ranges.len() == 1 && ranges[0].start() == ranges[0].end() {
                    let b = ranges[0].start();
                    if !b.is_ascii() {
                        return (prefixes, false);
                    }
                    let mut cur = prefixes;
                    append_byte(&mut cur, b, false);
                    (cur, true)
                } else if ranges.len() == 2
                    && ranges[0].start() == ranges[0].end()
                    && ranges[1].start() == ranges[1].end()
                    && ranges[0].start().is_ascii_uppercase()
                    && ranges[1].start() == ranges[0].start().to_ascii_lowercase()
                {
                    let mut cur = prefixes;
                    append_byte(&mut cur, ranges[1].start(), true);
                    (cur, true)
                } else {
                    let total: usize = ranges
                        .iter()
                        .map(regex_syntax::hir::ClassBytesRange::len)
                        .sum();
                    if total == 0
                        || total > 4
                        || prefixes.len() * total > MAX_PREFIXES
                        || ranges.iter().any(|r| !r.end().is_ascii())
                    {
                        return (prefixes, false);
                    }
                    let mut expanded = Vec::with_capacity(prefixes.len() * total);
                    for r in ranges {
                        for b in r.start()..=r.end() {
                            let mut branch = prefixes.clone();
                            append_byte(&mut branch, b, false);
                            expanded.extend(branch);
                        }
                    }
                    (expanded, true)
                }
            }
            HirKind::Class(Class::Unicode(cls)) => {
                let ranges = cls.ranges();
                if ranges.len() == 1 && ranges[0].start() == ranges[0].end() {
                    let c = ranges[0].start();
                    if !c.is_ascii() {
                        return (prefixes, false);
                    }
                    let mut cur = prefixes;
                    append_byte(&mut cur, c as u8, false);
                    (cur, true)
                } else if ranges.len() == 2
                    && ranges[0].start() == ranges[0].end()
                    && ranges[1].start() == ranges[1].end()
                    && ranges[0].start().is_ascii_uppercase()
                    && ranges[1].start() == ranges[0].start().to_ascii_lowercase()
                {
                    let mut cur = prefixes;
                    append_byte(&mut cur, ranges[1].start() as u8, true);
                    (cur, true)
                } else {
                    let total: usize = ranges
                        .iter()
                        .map(regex_syntax::hir::ClassUnicodeRange::len)
                        .sum();
                    if total == 0
                        || total > 4
                        || prefixes.len() * total > MAX_PREFIXES
                        || ranges.iter().any(|r| !r.end().is_ascii())
                    {
                        return (prefixes, false);
                    }
                    let mut expanded = Vec::with_capacity(prefixes.len() * total);
                    for r in ranges {
                        for c in r.start()..=r.end() {
                            let mut branch = prefixes.clone();
                            append_byte(&mut branch, c as u8, false);
                            expanded.extend(branch);
                        }
                    }
                    (expanded, true)
                }
            }
            HirKind::Capture(cap) => step(&cap.sub, prefixes),
            HirKind::Concat(subs) => {
                let mut cur = prefixes;
                for sub in subs {
                    let (next, cont) = step(sub, cur);
                    cur = next;
                    if !cont {
                        return (cur, false);
                    }
                }
                (cur, true)
            }
            HirKind::Alternation(subs) => {
                if subs.is_empty() || prefixes.len().saturating_mul(subs.len()) > MAX_PREFIXES {
                    return (prefixes, false);
                }
                let mut combined = Vec::new();
                let mut all_cont = true;
                for sub in subs {
                    let (branch, cont) = step(sub, prefixes.clone());
                    if combined.len() + branch.len() > MAX_PREFIXES {
                        return (prefixes, false);
                    }
                    combined.extend(branch);
                    all_cont &= cont;
                }
                (combined, all_cont)
            }
            HirKind::Repetition(rep) => {
                if rep.min == 0 && rep.max == Some(1) && prefixes.len() * 2 <= MAX_PREFIXES {
                    let (with_sub, cont) = step(&rep.sub, prefixes.clone());
                    if cont && prefixes.len() + with_sub.len() <= MAX_PREFIXES {
                        let mut both = prefixes;
                        both.extend(with_sub);
                        return (both, true);
                    }
                    (prefixes, false)
                } else if rep.min >= 1 {
                    let (once, cont) = step(&rep.sub, prefixes);
                    (once, cont && rep.max == Some(1))
                } else {
                    (prefixes, false)
                }
            }
        }
    }

    step(hir, vec![(Vec::new(), false)]).0
}

/// True if `sub` can match a wide character set (> 64 bytes) or is a compound
/// expression whose unbounded repetition (`*`/`+`) could drive NFA subset blowup.
/// Narrow single-class loops (`\s*`, `\w+`, `[0-9a-f]+`, `[ \t]*`) are 1-state
/// self-loops that add O(1) DFA states.
fn is_wide_unbounded_body(hir: &regex_syntax::hir::Hir) -> bool {
    use regex_syntax::hir::{Class, HirKind};
    match hir.kind() {
        HirKind::Literal(lit) => lit.0.len() > 1,
        HirKind::Class(Class::Bytes(cls)) => {
            cls.ranges()
                .iter()
                .map(regex_syntax::hir::ClassBytesRange::len)
                .sum::<usize>()
                > 64
        }
        HirKind::Class(Class::Unicode(cls)) => {
            cls.ranges()
                .iter()
                .map(regex_syntax::hir::ClassUnicodeRange::len)
                .sum::<usize>()
                > 64
        }
        HirKind::Capture(cap) => is_wide_unbounded_body(&cap.sub),
        HirKind::Empty | HirKind::Look(_) => false,
        HirKind::Concat(_) | HirKind::Alternation(_) | HirKind::Repetition(_) => true,
    }
}

/// Count `(counted_reps, wide_unbounded_reps)` in `hir`. A counted repetition
/// has `min >= 2` or `max >= Some(2)` (the NFA unrolling / counter source of
/// lazy DFA subset blowup). A wide unbounded repetition has `max == None` over
/// a wide class (> 64 bytes, e.g. `.`, `[^...]`) or compound sub-expression.
fn hir_repetition_counts(hir: &regex_syntax::hir::Hir) -> (usize, usize) {
    use regex_syntax::hir::HirKind;
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) | HirKind::Literal(_) | HirKind::Class(_) => (0, 0),
        HirKind::Capture(cap) => hir_repetition_counts(&cap.sub),
        HirKind::Concat(subs) | HirKind::Alternation(subs) => {
            let mut counted = 0usize;
            let mut wide_unbounded = 0usize;
            for s in subs {
                let (c, u) = hir_repetition_counts(s);
                counted += c;
                wide_unbounded += u;
            }
            (counted, wide_unbounded)
        }
        HirKind::Repetition(rep) => {
            let (mut counted, mut wide_unbounded) = hir_repetition_counts(&rep.sub);
            if rep.min >= 2 || rep.max.is_some_and(|m| m >= 2) {
                counted += 1;
            }
            if rep.max.is_none() && is_wide_unbounded_body(&rep.sub) {
                wide_unbounded += 1;
            }
            (counted, wide_unbounded)
        }
    }
}

/// True when every possible leading ASCII literal prefix of `hir` (>= 2 bytes
/// CS or >= 3 bytes CI) is absent from `hay` / `hay_lower`.
fn leading_literals_absent(
    hir: &regex_syntax::hir::Hir,
    hay: &[u8],
    hay_lower: &[u8],
    grams: &HaystackGrams,
    lower_grams: &HaystackGrams,
) -> bool {
    let prefixes = extract_leading_prefixes(hir);
    !prefixes.is_empty()
        && prefixes.into_iter().all(|(prefix, folded)| {
            let min_prefix = if folded { 3 } else { 2 };
            if prefix.len() < min_prefix {
                return false;
            }
            let gram_filter = if folded { lower_grams } else { grams };
            if !gram_filter.may_contain(&prefix) {
                return true;
            }
            let target = if folded { hay_lower } else { hay };
            memchr::memmem::find(target, &prefix).is_none()
        })
}

fn hir_leaf_count(hir: &regex_syntax::hir::Hir) -> usize {
    use regex_syntax::hir::HirKind;
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => 0,
        HirKind::Literal(lit) => lit.0.len(),
        HirKind::Class(_) => 1,
        HirKind::Capture(cap) => hir_leaf_count(&cap.sub),
        HirKind::Concat(subs) | HirKind::Alternation(subs) => subs
            .iter()
            .fold(0usize, |acc, s| acc.saturating_add(hir_leaf_count(s))),
        HirKind::Repetition(rep) => hir_leaf_count(&rep.sub),
    }
}

/// Fast validator-only wrapper around [`probe`]: skips building a lazy DFA and
/// scanning the 192 KiB haystack when the parsed HIR proves the automaton
/// cannot grow unboundedly on `hay` (either every leading literal prefix is
/// absent from `hay`, or it has no counted repetitions and at most one
/// unbounded loop with a small AST — whose complete DFA has O(|pattern|)
/// states, orders of magnitude below the explosion threshold).
fn probe_for_validator(
    pattern: &str,
    case_insensitive: bool,
    hay: &[u8],
    hay_lower: &[u8],
) -> Option<Explosion> {
    let (hir, ascii) = match regex_syntax::ParserBuilder::new()
        .case_insensitive(case_insensitive)
        .multi_line(true)
        .unicode(false)
        .utf8(false)
        .build()
        .parse(pattern)
    {
        Ok(hir) => (hir, true),
        Err(_) => {
            let hir = regex_syntax::ParserBuilder::new()
                .case_insensitive(case_insensitive)
                .multi_line(true)
                .build()
                .parse(pattern)
                .ok()?;
            (hir, false)
        }
    };

    if leading_literals_absent(
        &hir,
        hay,
        hay_lower,
        haystack_grams(),
        haystack_lower_grams(),
    ) {
        return Some(Explosion {
            gave_up: false,
            cache_clears: 0,
            state_bytes: 0,
            growth_bytes: 0,
        });
    }

    let (counted_reps, wide_unbounded_reps) = hir_repetition_counts(&hir);
    if counted_reps == 0 && wide_unbounded_reps <= 1 && hir_leaf_count(&hir) <= 80 {
        return Some(Explosion {
            gave_up: false,
            cache_clears: 0,
            state_bytes: 0,
            growth_bytes: 0,
        });
    }

    let nfa = regex_automata::nfa::thompson::Compiler::new()
        .configure(regex_automata::nfa::thompson::Config::new().utf8(!ascii))
        .build_from_hir(&hir)
        .ok()?;
    let byte_states = nfa
        .states()
        .iter()
        .filter(|s| {
            matches!(
                s,
                regex_automata::nfa::thompson::State::ByteRange { .. }
                    | regex_automata::nfa::thompson::State::Sparse(_)
                    | regex_automata::nfa::thompson::State::Dense(_)
            )
        })
        .count();
    if byte_states <= 7 {
        return Some(Explosion {
            gave_up: false,
            cache_clears: 0,
            state_bytes: 0,
            growth_bytes: 0,
        });
    }
    let dfa = DFA::builder()
        .configure(
            DFA::config()
                .cache_capacity(crate::composite_rules::evaluators::REGEX_DFA_CACHE_BYTES)
                .minimum_cache_clear_count(Some(3))
                .minimum_bytes_per_state(Some(10)),
        )
        .build_from_nfa(nfa)
        .ok()?;
    Some(run_dfa_probe(&dfa, hay))
}

fn scan_dfa_range(
    dfa: &DFA,
    cache: &mut regex_automata::hybrid::dfa::Cache,
    hay: &[u8],
    lo: usize,
    hi: usize,
) -> Option<bool> {
    let mut start = lo;
    while start <= hi {
        let input = Input::new(hay).range(start..hi).anchored(Anchored::No);
        match dfa.try_search_fwd(cache, &input) {
            Ok(Some(m)) => start = m.offset().max(start + 1),
            Ok(None) => return None,
            Err(e) => return Some(matches!(e.kind(), MatchErrorKind::GaveUp { .. })),
        }
    }
    None
}

fn run_dfa_probe(dfa: &DFA, hay: &[u8]) -> Explosion {
    let mut cache = dfa.create_cache();
    let mut gave_up = false;
    // Three legs over one cache; growth is measured on the last one.
    let leg = hay.len() / 3;
    let mut after_first = 0usize;
    let mut before_last = 0usize;
    'legs: for (leg_idx, (lo, hi)) in [(0, leg), (leg, 2 * leg), (2 * leg, hay.len())]
        .into_iter()
        .enumerate()
    {
        if leg_idx == 0 && hi - lo >= 32 << 10 {
            let mid1 = lo + (16 << 10);
            let mid2 = lo + (32 << 10);
            if let Some(g) = scan_dfa_range(dfa, &mut cache, hay, lo, mid1) {
                gave_up = g;
                break 'legs;
            }
            let m16 = cache.memory_usage();
            if let Some(g) = scan_dfa_range(dfa, &mut cache, hay, mid1, mid2) {
                gave_up = g;
                break 'legs;
            }
            let m32 = cache.memory_usage();
            // Zero new DFA states across an entire 16 KiB (~800 statements)
            // after 16 KiB of warmup means the reachable state graph on the
            // synthetic bundle vocabulary has already saturated.
            if cache.clear_count() == 0 && m32 == m16 {
                return Explosion {
                    gave_up: false,
                    cache_clears: 0,
                    state_bytes: m32,
                    growth_bytes: 0,
                };
            }
            if let Some(g) = scan_dfa_range(dfa, &mut cache, hay, mid2, hi) {
                gave_up = g;
                break 'legs;
            }
        } else if let Some(g) = scan_dfa_range(dfa, &mut cache, hay, lo, hi) {
            gave_up = g;
            break 'legs;
        }
        if leg_idx == 0 {
            after_first = cache.memory_usage();
        } else if leg_idx == 1 {
            before_last = cache.memory_usage();
            // If the DFA added <= 1 KiB of new states across an entire 64 KiB
            // second leg with zero cache clears, it has plateaued and cannot
            // grow by >= 32 KiB in the identically distributed third leg.
            if cache.clear_count() == 0 && before_last.saturating_sub(after_first) <= 1024 {
                break;
            }
        }
    }
    let state_bytes = cache.memory_usage();
    Explosion {
        gave_up,
        cache_clears: cache.clear_count(),
        state_bytes,
        growth_bytes: state_bytes.saturating_sub(before_last),
    }
}

// ---------------------------------------------------------------- probe

/// What the production lazy DFA did on the haystack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Explosion {
    /// The engine hit its give-up thresholds (production falls back to the
    /// PikeVM for the rest of the search).
    pub(crate) gave_up: bool,
    /// Times the cache filled and was cleared before the search ended.
    pub(crate) cache_clears: usize,
    /// Bytes of DFA state in the cache when the search ended (states built
    /// since the last clear).
    pub(crate) state_bytes: usize,
    /// State bytes added while scanning the last leg of the haystack.
    pub(crate) growth_bytes: usize,
}

impl Explosion {
    pub(crate) fn is_pathological(self) -> bool {
        self.gave_up || self.cache_clears > 0 || self.growth_bytes >= GROWTH_BYTES_LIMIT
    }
}

/// Run the lazy DFA over `hay` as production does — same syntax flags,
/// same cache size, same give-up thresholds, unanchored, every match,
/// resuming after each — and read its counters. `None` when the pattern
/// does not compile (another validator reports that).
pub(crate) fn probe(pattern: &str, case_insensitive: bool, hay: &[u8]) -> Option<Explosion> {
    let syntax = regex_automata::util::syntax::Config::new()
        .case_insensitive(case_insensitive)
        .multi_line(true);
    let mut builder = DFA::builder();
    builder.configure(
        DFA::config()
            .cache_capacity(crate::composite_rules::evaluators::REGEX_DFA_CACHE_BYTES)
            .minimum_cache_clear_count(Some(3))
            .minimum_bytes_per_state(Some(10)),
    );
    let dfa = match builder
        .clone()
        .syntax(syntax.unicode(false).utf8(false))
        .build(pattern)
    {
        Ok(dfa) => dfa,
        // A pattern that needs Unicode mode runs on the Unicode engine.
        Err(_) => builder.syntax(syntax).build(pattern).ok()?,
    };
    let mut cache = dfa.create_cache();
    let mut gave_up = false;
    // Three legs over one cache; growth is measured on the last one.
    let leg = hay.len() / 3;
    let mut after_first = 0usize;
    let mut before_last = 0usize;
    'legs: for (leg_idx, (lo, hi)) in [(0, leg), (leg, 2 * leg), (2 * leg, hay.len())]
        .into_iter()
        .enumerate()
    {
        let mut start = lo;
        while start <= hi {
            let input = Input::new(hay).range(start..hi).anchored(Anchored::No);
            match dfa.try_search_fwd(&mut cache, &input) {
                Ok(Some(m)) => start = m.offset().max(start + 1),
                Ok(None) => break,
                Err(e) => {
                    gave_up = matches!(e.kind(), MatchErrorKind::GaveUp { .. });
                    break 'legs;
                }
            }
        }
        if leg_idx == 0 {
            after_first = cache.memory_usage();
        } else if leg_idx == 1 {
            before_last = cache.memory_usage();
            // If the DFA added <= 1 KiB of new states across an entire 64 KiB
            // second leg with zero cache clears, it has plateaued and cannot
            // grow by >= 32 KiB in the identically distributed third leg.
            if cache.clear_count() == 0 && before_last.saturating_sub(after_first) <= 1024 {
                break;
            }
        }
    }
    let state_bytes = cache.memory_usage();
    Some(Explosion {
        gave_up,
        cache_clears: cache.clear_count(),
        state_bytes,
        growth_bytes: state_bytes.saturating_sub(before_last),
    })
}

/// Probe a pattern on the standard haystack.
pub(crate) fn explosion(pattern: &str, case_insensitive: bool) -> Option<Explosion> {
    probe(pattern, case_insensitive, haystack())
}

// ---------------------------------------------------------------- validator

/// The regexes that scan whole files or blobs — wherever a rule lists them —
/// which is where a lazy DFA that explodes costs per byte.
fn candidates<'a>(
    traits: &'a [TraitDefinition],
    composites: &'a [CompositeTrait],
) -> Vec<RuleRegex<'a>> {
    rule_regexes(traits, composites)
        .into_iter()
        .filter(RuleRegex::reads_broad_input)
        .collect()
}

/// Outcome of one run, for the summary line and tests.
#[derive(Debug, Default)]
pub(crate) struct ExplosionReport {
    pub(crate) candidates: usize,
    pub(crate) flagged: usize,
    pub(crate) elapsed_ms: u128,
}

/// Probe every text/raw regex; one warning per pathological pattern.
pub(crate) fn find_pathological_regex_patterns(
    traits: &[TraitDefinition],
    composites: &[CompositeTrait],
    warnings: &mut Vec<String>,
) -> ExplosionReport {
    let started = Instant::now();
    let hay = haystack();
    let hay_lower = haystack_lower();
    let cands = candidates(traits, composites);
    // Probed once per distinct pattern: the probe is a pure function of the
    // pattern and its flag, and the same regex recurs across many traits.
    let mut slot_of: HashMap<(&str, bool), usize> = HashMap::new();
    let mut distinct: Vec<(&str, bool)> = Vec::new();
    let slots: Vec<usize> = cands
        .iter()
        .map(|c| {
            *slot_of
                .entry((c.pattern, c.case_insensitive))
                .or_insert_with(|| {
                    distinct.push((c.pattern, c.case_insensitive));
                    distinct.len() - 1
                })
        })
        .collect();
    // The probe is a function of the pattern, its flag, the haystack and the
    // cache size, so an earlier run's result stands for any pattern unchanged.
    let facts = super::facts_cache::active();
    let cache_bytes = crate::composite_rules::evaluators::REGEX_DFA_CACHE_BYTES as u64;
    let probes: Vec<Option<Explosion>> = distinct
        .par_iter()
        .map(|&(pattern, case_insensitive)| {
            let run = || probe_for_validator(pattern, case_insensitive, hay, hay_lower);
            match &facts {
                Some(facts) => facts.memoized(
                    super::facts_cache::key(
                        "regex-explosion",
                        &[
                            // v2: patterns that need Unicode mode are probed too.
                            b"v2",
                            pattern.as_bytes(),
                            &[u8::from(case_insensitive)],
                            &cache_bytes.to_le_bytes(),
                            &(HAYSTACK_BYTES as u64).to_le_bytes(),
                        ],
                    ),
                    run,
                ),
                None => run(),
            }
        })
        .collect();
    let hits: Vec<(usize, Explosion)> = slots
        .iter()
        .enumerate()
        .filter_map(|(i, &slot)| {
            let e = probes[slot]?;
            e.is_pathological().then_some((i, e))
        })
        .collect();
    for (i, e) in &hits {
        let c = &cands[*i];
        let how = if e.gave_up {
            "gave up (PikeVM fallback in production)".to_string()
        } else if e.cache_clears > 0 {
            format!(
                "filled and cleared its {} KB cache {} times",
                crate::composite_rules::evaluators::REGEX_DFA_CACHE_BYTES >> 10,
                e.cache_clears
            )
        } else {
            format!(
                "was still growing — {} KB of new states over the last {} KB (a typical trait regex adds none)",
                e.growth_bytes >> 10,
                LEG_BYTES >> 10
            )
        };
        warnings.push(format!(
            "Regex explosion: {} — on {} KB of bundle-shaped text the lazy DFA of the `type: {}` regex in its {} {}. Pattern: {}",
            c.rule(),
            HAYSTACK_BYTES >> 10,
            c.reads,
            c.place,
            how,
            c.pattern
        ));
    }
    let report = ExplosionReport {
        candidates: cands.len(),
        flagged: hits.len(),
        elapsed_ms: started.elapsed().as_millis(),
    };
    tracing::info!(
        candidates = report.candidates,
        flagged = report.flagged,
        elapsed_ms = report.elapsed_ms,
        "regex-explosion: lazy-DFA explosion check"
    );
    report
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn haystack_is_deterministic_bundle_shaped_text() {
        let a = synthetic_bundle(64 << 10);
        let b = synthetic_bundle(64 << 10);
        assert_eq!(a, b);
        assert_eq!(a.len(), 64 << 10);
        assert!(a.is_ascii());
        let slashes = a.iter().filter(|&&c| c == b'/').count();
        let newlines = a.iter().filter(|&&c| c == b'\n').count();
        assert!(slashes > 500, "slashes: {slashes}");
        assert!(newlines > 10 && newlines < 2000, "newlines: {newlines}");
        let longest = a.split(|&c| c == b'\n').map(<[u8]>::len).max().unwrap_or(0);
        assert!(longest > 2000, "longest line: {longest}");
    }

    /// These rewrites: each pathological original is flagged,
    /// each presence-equivalent rewrite is not.
    #[test]
    fn rewritten_patterns_stop_exploding() {
        let pairs = [
            (
                r#"(^|[\\/])[^\r\n]{1,120}\.vmx($|[\s"'`])"#,
                // One counter, not two: the line-start branch stops at the
                // first slash, where the slash branch takes over.
                r#"(^[^\r\n\\/]{1,120}|[\\/][^\r\n\\/]{0,120})\.vmx($|[\s"'`])"#,
            ),
            (
                r"(wget\s+-O|>\s*)[^\n]{0,120}(/dev/shm/|/tmp/)\.[a-zA-Z0-9][a-zA-Z0-9._-]{2,120}\b",
                r"(wget\s+-O[^\n]{0,120}|>\s*[^\n>]{0,120})(/dev/shm/|/tmp/)\.[a-zA-Z0-9][a-zA-Z0-9._-]{2,120}\b",
            ),
            (
                r#"(?i)[/\\~]([^"\r\n]{0,60}[/\\])?source\s+code"#,
                r#"(?i)[/\\~](source\s+code|[^"\r\n/\\]{0,60}[/\\]source\s+code)"#,
            ),
            (
                r"\{[^}\n]{0,120}\[[^\]]{1,80}\]\s*:[^}\n]{0,120}\}\s*=",
                r"\{[^{}\n]{0,120}\[[^\[\]]{1,80}\]\s*:[^}\n]{0,120}\}\s*=",
            ),
            (
                r"[a-zA-Z_$][\w$]{0,40}\.click\s*\(\s*\)",
                r"\b[a-zA-Z_$][\w$]*\.click\s*\(\s*\)",
            ),
            (
                r"\[[^\r\n]{1,900}\]\s*\([^;\r\n]{1,256},\s*0\s*,\s*(false|true)\s*\)",
                r"\[[^\r\n\]]{1,900}\]\s*\([^;\r\n]{1,256},\s*0\s*,\s*(false|true)\s*\)",
            ),
        ];
        for (bad, good) in pairs {
            let b = explosion(bad, false).unwrap();
            let g = explosion(good, false).unwrap();
            assert!(b.is_pathological(), "should explode: {bad} ({b:?})");
            assert!(!g.is_pathological(), "should not explode: {good} ({g:?})");
        }
    }

    /// A pattern byte mode rejects (`\p{Greek}` needs Unicode tables) runs on
    /// the Unicode engine in production, so it is probed there too.
    #[test]
    fn patterns_that_need_unicode_are_probed() {
        assert!(explosion(r"\p{Greek}+x", false).is_some());
        assert!(explosion("(?=lookahead)", false).is_none());
    }

    #[test]
    fn well_formed_patterns_are_quiet() {
        for p in [
            r"\bchild_process\b",
            r"\bpassword\s*[:=]",
            r"https?://[A-Za-z0-9.-]{1,64}/[A-Za-z0-9._/-]{1,64}",
            r"\bexec(Sync)?\s*\(",
            r"/tmp/\.[A-Za-z0-9][A-Za-z0-9._-]{2,64}\b",
            r"(?i)\b(this\s+)?(document|pdf|file)\s+(is|appears to be)\s+corrupt(ed)?\b",
            r"\b\d{1,3}\.\d{1,3}\.0\.0\b",
            r"[^\n]{0,200}\bnet(\.exe)?\s+session\b",
            r"\bfunction\s+[A-Za-z_$][\w$]*\s*\(",
        ] {
            let e = explosion(p, false).unwrap();
            assert!(!e.is_pathological(), "should not explode: {p} ({e:?})");
        }
    }

    #[test]
    fn double_overlapping_run_gives_up() {
        let e = explosion(r"\w[^\n]{0,120}\w[^\n]{0,120}\.vmx\b", false).unwrap();
        assert!(e.is_pathological(), "{e:?}");
    }
}
