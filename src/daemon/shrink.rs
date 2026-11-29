//! Reduce a hook body to what wormhole needs, while it streams in. Every JSON string longer
//! than `KEEP` bytes (file contents, tool output) is replaced by `""`; everything else is
//! copied. Memory stays bounded whatever the body size, and the event name, session, cwd,
//! tool name and file path survive.

/// Strings up to this many bytes are kept.
const KEEP: usize = 4096;
/// Most bytes of reduced output; more means the body is not a plausible hook input.
const MAX_OUT: usize = 1024 * 1024;

#[derive(Default)]
pub(crate) struct Shrinker {
    out: Vec<u8>,
    cur: Vec<u8>,
    in_str: bool,
    esc: bool,
    long: bool,
    overflow: bool,
}

impl Shrinker {
    fn keep(&mut self, b: u8) {
        if self.long {
            return;
        }
        if self.cur.len() < KEEP {
            self.cur.push(b);
        } else {
            self.long = true;
            self.cur.clear();
        }
    }

    pub fn feed(&mut self, chunk: &[u8]) {
        for &b in chunk {
            if self.overflow {
                return;
            }
            if self.in_str {
                if self.esc {
                    self.esc = false;
                    self.keep(b);
                } else if b == b'\\' {
                    self.esc = true;
                    self.keep(b);
                } else if b == b'"' {
                    self.in_str = false;
                    self.out.push(b'"');
                    if !self.long {
                        self.out.extend_from_slice(&self.cur);
                    }
                    self.out.push(b'"');
                    self.cur.clear();
                    self.long = false;
                } else {
                    self.keep(b);
                }
            } else if b == b'"' {
                self.in_str = true;
            } else {
                self.out.push(b);
            }
            if self.out.len() > MAX_OUT {
                self.overflow = true;
            }
        }
    }

    /// The reduced body, or `None` if it was too large or ended inside a string.
    pub fn finish(self) -> Option<Vec<u8>> {
        (!self.overflow && !self.in_str).then_some(self.out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn shrink(s: &str, chunk: usize) -> Option<Value> {
        let mut sh = Shrinker::default();
        for c in s.as_bytes().chunks(chunk) {
            sh.feed(c);
        }
        serde_json::from_slice(&sh.finish()?).ok()
    }

    #[test]
    fn drops_long_strings_keeps_short_ones() {
        let v = json!({"hook_event_name": "PreToolUse", "tool_input": {
            "file_path": "/r/a \"q\" \\ é.rs", "content": "x\"\\".repeat(10_000)}, "n": [1, 2.5, true, null]});
        for chunk in [1, 7, 4096, 1 << 20] {
            let r = shrink(&v.to_string(), chunk).unwrap();
            assert_eq!(r["hook_event_name"], "PreToolUse");
            assert_eq!(r["tool_input"]["file_path"], "/r/a \"q\" \\ é.rs");
            assert_eq!(r["tool_input"]["content"], "");
            assert_eq!(r["n"], json!([1, 2.5, true, null]));
        }
    }

    #[test]
    fn rejects_oversized_or_unterminated_input() {
        assert!(shrink(&format!("[{}0]", "1,".repeat(MAX_OUT)), 4096).is_none());
        assert!(shrink("{\"a\": \"never closed", 3).is_none());
    }

    /// xorshift64*: a seeded generator, so a failing case can be replayed from its seed.
    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 32) as usize % n
        }
    }

    fn ws(r: &mut Rng, raw: &mut String) {
        for _ in 0..r.below(3) {
            raw.push([' ', '\t', '\n', '\r'][r.below(4)]);
        }
    }

    /// Appends one character of a JSON string body, escaped in one of the ways JSON allows.
    fn push_char(r: &mut Rng, c: char, raw: &mut String) {
        match c {
            '"' => raw.push_str("\\\""),
            '\\' => raw.push_str("\\\\"),
            '\n' if r.below(2) == 0 => raw.push_str("\\n"),
            '/' if r.below(2) == 0 => raw.push_str("\\/"),
            c if (c as u32) < 0x20 || r.below(4) == 0 => {
                let mut units = [0u16; 2];
                for u in c.encode_utf16(&mut units) {
                    raw.push_str(&format!("\\u{u:04x}"));
                }
            }
            c => raw.push(c),
        }
    }

    /// Appends a string whose encoded body is `prefix` and then more, `len` bytes in all (at least
    /// the prefix), and returns its decoded value.
    fn gen_str(r: &mut Rng, prefix: &str, len: usize, raw: &mut String) -> String {
        const CHARS: [char; 10] = ['a', ' ', '"', '\\', '/', '\u{1}', '\n', 'é', '中', '😀'];
        raw.push('"');
        let start = raw.len();
        raw.push_str(prefix);
        let mut s = prefix.to_string();
        // The longest escape (a surrogate pair) is 12 bytes; pad the rest with 'a'.
        while raw.len() - start + 12 < len {
            let c = CHARS[r.below(CHARS.len())];
            push_char(r, c, raw);
            s.push(c);
        }
        while raw.len() - start < len {
            raw.push('a');
            s.push('a');
        }
        raw.push('"');
        s
    }

    /// Appends a random JSON value to `raw` and returns the value the shrinker should give back.
    fn gen(r: &mut Rng, depth: u32, raw: &mut String) -> Value {
        ws(r, raw);
        let pick = if depth == 0 { r.below(5) } else { r.below(7) };
        let v = match pick {
            0 => {
                let w = ["null", "true", "false"][r.below(3)];
                raw.push_str(w);
                serde_json::from_str(w).unwrap()
            }
            1 => {
                let n = ["0", "-1", "42", "2.5", "-1e10", "1.5E+300", "0.001"][r.below(7)];
                raw.push_str(n);
                serde_json::from_str(n).unwrap()
            }
            2..=4 => {
                let len = match r.below(4) {
                    0 => r.below(40),
                    1 => KEEP - 3 + r.below(7),
                    2 => r.below(KEEP + 1),
                    _ => KEEP + 1 + r.below(3 * KEEP),
                };
                let s = gen_str(r, "", len, raw);
                Value::String(if len <= KEEP { s } else { String::new() })
            }
            5 => {
                raw.push('[');
                let mut a = Vec::new();
                for i in 0..r.below(6) {
                    if i > 0 {
                        raw.push(',');
                    }
                    a.push(gen(r, depth - 1, raw));
                }
                ws(r, raw);
                raw.push(']');
                Value::Array(a)
            }
            _ => {
                raw.push('{');
                let mut m = serde_json::Map::new();
                for i in 0..r.below(6) {
                    if i > 0 {
                        raw.push(',');
                    }
                    ws(r, raw);
                    // A distinct prefix keeps keys unique, so no key overwrites another.
                    let len = r.below(30);
                    let key = gen_str(r, &format!("{i}_"), len, raw);
                    ws(r, raw);
                    raw.push(':');
                    m.insert(key, gen(r, depth - 1, raw));
                }
                ws(r, raw);
                raw.push('}');
                Value::Object(m)
            }
        };
        ws(r, raw);
        v
    }

    /// Issue #6: for any valid JSON fed in any chunking, the output parses, every string whose
    /// encoded body is at most `KEEP` bytes (keys included) comes back unchanged, longer ones come
    /// back as `""`, and everything else (numbers, literals, nesting, order) is kept.
    #[test]
    fn property_valid_json_in_any_chunking_parses_and_keeps_short_strings() {
        for seed in 1..=300u64 {
            let mut r = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            let mut raw = String::new();
            let want = gen(&mut r, 4, &mut raw);
            assert!(
                serde_json::from_str::<Value>(&raw).is_ok(),
                "seed {seed}: generator made invalid JSON"
            );
            let varied: Vec<usize> = (0..64).map(|_| 1 + r.below(KEEP + 2)).collect();
            for (name, sizes) in [
                ("1", vec![1]),
                ("4095", vec![KEEP - 1]),
                ("4096", vec![KEEP]),
                ("4097", vec![KEEP + 1]),
                ("whole", vec![raw.len().max(1)]),
                ("varied", varied.clone()),
            ] {
                let mut sh = Shrinker::default();
                let (mut rest, mut i) = (raw.as_bytes(), 0);
                while !rest.is_empty() {
                    let (c, tail) = rest.split_at(sizes[i % sizes.len()].min(rest.len()));
                    sh.feed(c);
                    (rest, i) = (tail, i + 1);
                }
                let out = sh
                    .finish()
                    .unwrap_or_else(|| panic!("seed {seed}, chunks {name}: rejected"));
                let got: Value = serde_json::from_slice(&out).unwrap_or_else(|e| {
                    panic!("seed {seed}, chunks {name}: output does not parse: {e}")
                });
                assert_eq!(got, want, "seed {seed}, chunks {name}");
            }
        }
    }
}
