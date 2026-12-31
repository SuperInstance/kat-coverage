//! Minimal zero-dep JSON for `kat-manifest/v1` input and report output.
//!
//! Deliberate constraints (house style, determinism first):
//! - Numbers must be **integers representable as i64**; fractions and
//!   exponents are a parse error. This removes every float-formatting
//!   non-determinism from the report bytes (the jcs-float lesson: exact
//!   midpoints are where implementations diverge).
//! - Object key order is preserved as written; the serializer emits
//!   structures field-by-field in fixed order, so output is canonical.
//! - Duplicate object keys are an error (a manifest with `"n"` twice is
//!   ambiguous input, not something to guess on).

use std::fmt::Write as _;

#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub fn get<'a>(&'a self, key: &str) -> Option<&'a Json> {
        match self {
            Json::Obj(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i64> {
        match self {
            Json::Int(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub fn type_name(&self) -> &'static str {
        match self {
            Json::Null => "null",
            Json::Bool(_) => "bool",
            Json::Int(_) => "integer",
            Json::Str(_) => "string",
            Json::Arr(_) => "array",
            Json::Obj(_) => "object",
        }
    }

    /// Parse a complete JSON document. Errors carry a char offset.
    pub fn parse(text: &str) -> Result<Json, String> {
        let chars: Vec<char> = text.chars().collect();
        let mut p = P { c: &chars, i: 0 };
        p.ws();
        let v = p.value()?;
        p.ws();
        if p.i != p.c.len() {
            return Err(p.err_at("trailing characters after document"));
        }
        Ok(v)
    }

    /// Pretty-print with 2-space indent at the given depth. Key order is the
    /// stored order — callers build objects in canonical order.
    pub fn to_pretty(&self, out: &mut String, depth: usize) {
        let pad = "  ".repeat(depth + 1);
        let padc = "  ".repeat(depth);
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(true) => out.push_str("true"),
            Json::Bool(false) => out.push_str("false"),
            Json::Int(v) => {
                let _ = write!(out, "{}", v);
            }
            Json::Str(s) => write_str(s, out),
            Json::Arr(a) => {
                if a.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push_str("[\n");
                for (idx, item) in a.iter().enumerate() {
                    out.push_str(&pad);
                    item.to_pretty(out, depth + 1);
                    if idx + 1 < a.len() {
                        out.push_str(",\n");
                    }
                }
                let _ = write!(out, "\n{}]", padc);
            }
            Json::Obj(m) => {
                if m.is_empty() {
                    out.push_str("{}");
                    return;
                }
                out.push_str("{\n");
                for (idx, (k, v)) in m.iter().enumerate() {
                    out.push_str(&pad);
                    write_str(k, out);
                    out.push_str(": ");
                    v.to_pretty(out, depth + 1);
                    if idx + 1 < m.len() {
                        out.push_str(",\n");
                    }
                }
                let _ = write!(out, "\n{}}}", padc);
            }
        }
    }

    pub fn pretty(&self) -> String {
        let mut s = String::new();
        self.to_pretty(&mut s, 0);
        s.push('\n');
        s
    }

    /// Compact single-line form (used inside witnesses and ids only).
    pub fn compact(&self) -> String {
        let mut s = String::new();
        match self {
            Json::Null => s.push_str("null"),
            Json::Bool(b) => {
                let _ = write!(s, "{}", b);
            }
            Json::Int(v) => {
                let _ = write!(s, "{}", v);
            }
            Json::Str(x) => write_str(x, &mut s),
            Json::Arr(a) => {
                s.push('[');
                for (i, item) in a.iter().enumerate() {
                    if i > 0 {
                        s.push(',');
                    }
                    s.push_str(&item.compact());
                }
                s.push(']');
            }
            Json::Obj(m) => {
                s.push('{');
                for (i, (k, v)) in m.iter().enumerate() {
                    if i > 0 {
                        s.push(',');
                    }
                    write_str(k, &mut s);
                    s.push(':');
                    s.push_str(&v.compact());
                }
                s.push('}');
            }
        }
        s
    }
}

fn write_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

struct P<'a> {
    c: &'a [char],
    i: usize,
}

impl<'a> P<'a> {
    fn err_at(&self, msg: &str) -> String {
        format!("json error at char {}: {}", self.i, msg)
    }

    fn ws(&mut self) {
        while self.i < self.c.len() && matches!(self.c[self.i], ' ' | '\t' | '\n' | '\r') {
            self.i += 1;
        }
    }

    fn peek(&self) -> Option<char> {
        self.c.get(self.i).copied()
    }

    fn eat(&mut self, ch: char) -> Result<(), String> {
        if self.peek() == Some(ch) {
            self.i += 1;
            Ok(())
        } else {
            Err(self.err_at(&format!("expected '{}'", ch)))
        }
    }

    fn value(&mut self) -> Result<Json, String> {
        match self.peek() {
            None => Err(self.err_at("unexpected end of input")),
            Some('{') => self.object(),
            Some('[') => self.array(),
            Some('"') => Ok(Json::Str(self.string()?)),
            Some('t') => self.lit("true", Json::Bool(true)),
            Some('f') => self.lit("false", Json::Bool(false)),
            Some('n') => self.lit("null", Json::Null),
            Some(c) if c == '-' || c.is_ascii_digit() => self.number(),
            Some(c) => Err(self.err_at(&format!("unexpected character '{}'", c))),
        }
    }

    fn lit(&mut self, word: &str, v: Json) -> Result<Json, String> {
        for ch in word.chars() {
            if self.peek() != Some(ch) {
                return Err(self.err_at(&format!("expected '{}'", word)));
            }
            self.i += 1;
        }
        Ok(v)
    }

    fn object(&mut self) -> Result<Json, String> {
        self.eat('{')?;
        let mut m: Vec<(String, Json)> = Vec::new();
        self.ws();
        if self.peek() == Some('}') {
            self.i += 1;
            return Ok(Json::Obj(m));
        }
        loop {
            self.ws();
            let k = self.string()?;
            self.ws();
            self.eat(':')?;
            self.ws();
            let v = self.value()?;
            if m.iter().any(|(ek, _)| ek == &k) {
                return Err(self.err_at(&format!("duplicate key '{}'", k)));
            }
            m.push((k, v));
            self.ws();
            match self.peek() {
                Some(',') => {
                    self.i += 1;
                }
                Some('}') => {
                    self.i += 1;
                    return Ok(Json::Obj(m));
                }
                _ => return Err(self.err_at("expected ',' or '}'")),
            }
        }
    }

    fn array(&mut self) -> Result<Json, String> {
        self.eat('[')?;
        let mut a = Vec::new();
        self.ws();
        if self.peek() == Some(']') {
            self.i += 1;
            return Ok(Json::Arr(a));
        }
        loop {
            self.ws();
            a.push(self.value()?);
            self.ws();
            match self.peek() {
                Some(',') => {
                    self.i += 1;
                }
                Some(']') => {
                    self.i += 1;
                    return Ok(Json::Arr(a));
                }
                _ => return Err(self.err_at("expected ',' or ']'")),
            }
        }
    }

    fn string(&mut self) -> Result<String, String> {
        self.eat('"')?;
        let mut s = String::new();
        loop {
            let ch = self.peek().ok_or_else(|| self.err_at("unterminated string"))?;
            self.i += 1;
            match ch {
                '"' => return Ok(s),
                '\\' => {
                    let e = self
                        .peek()
                        .ok_or_else(|| self.err_at("unterminated escape"))?;
                    self.i += 1;
                    match e {
                        '"' => s.push('"'),
                        '\\' => s.push('\\'),
                        '/' => s.push('/'),
                        'b' => s.push('\u{8}'),
                        'f' => s.push('\u{c}'),
                        'n' => s.push('\n'),
                        'r' => s.push('\r'),
                        't' => s.push('\t'),
                        'u' => {
                            let cp = self.hex4()?;
                            if (0xD800..0xDC00).contains(&cp) {
                                // high surrogate: must be followed by \uDCxx
                                if self.peek() != Some('\\') {
                                    return Err(self.err_at("lone high surrogate"));
                                }
                                self.i += 1;
                                if self.peek() != Some('u') {
                                    return Err(self.err_at("expected \\u low surrogate"));
                                }
                                self.i += 1;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err(self.err_at("bad low surrogate"));
                                }
                                let full = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                s.push(char::from_u32(full).ok_or_else(|| self.err_at("bad surrogate pair"))?);
                            } else if (0xDC00..0xE000).contains(&cp) {
                                return Err(self.err_at("lone low surrogate"));
                            } else {
                                s.push(char::from_u32(cp).ok_or_else(|| self.err_at("invalid code point"))?);
                            }
                        }
                        other => return Err(self.err_at(&format!("bad escape '\\{}'", other))),
                    }
                }
                c if (c as u32) < 0x20 => return Err(self.err_at("control char in string")),
                c => s.push(c),
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let mut v: u32 = 0;
        for _ in 0..4 {
            let ch = self.peek().ok_or_else(|| self.err_at("truncated \\u escape"))?;
            self.i += 1;
            let d = ch.to_digit(16).ok_or_else(|| self.err_at("bad hex digit in \\u escape"))?;
            v = v * 16 + d;
        }
        Ok(v)
    }

    fn number(&mut self) -> Result<Json, String> {
        let start = self.i;
        if self.peek() == Some('-') {
            self.i += 1;
        }
        let ds = self.i;
        while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
            self.i += 1;
        }
        if self.i == ds {
            return Err(self.err_at("expected digits"));
        }
        if self.c[ds] == '0' && ds + 1 < self.i && self.c[ds + 1].is_ascii_digit() {
            return Err(self.err_at("leading zeros are not valid JSON"));
        }
        if matches!(self.peek(), Some('.') | Some('e') | Some('E')) {
            return Err(self.err_at(
                "non-integer number: kat-coverage manifests must use integers (floats would make report bytes implementation-dependent)",
            ));
        }
        let text: String = self.c[start..self.i].iter().collect();
        text.parse::<i64>()
            .map(Json::Int)
            .map_err(|_| self.err_at(&format!("integer '{}' out of i64 range", text)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_empty_obj_and_arr() {
        assert_eq!(Json::parse("{}").unwrap(), Json::Obj(vec![]));
        assert_eq!(Json::parse("[]").unwrap(), Json::Arr(vec![]));
    }

    #[test]
    fn parse_scalars() {
        assert_eq!(Json::parse("true").unwrap(), Json::Bool(true));
        assert_eq!(Json::parse("false").unwrap(), Json::Bool(false));
        assert_eq!(Json::parse("null").unwrap(), Json::Null);
        assert_eq!(Json::parse("-42").unwrap(), Json::Int(-42));
        assert_eq!(Json::parse("4611686018427387903").unwrap(), Json::Int(4611686018427387903));
    }

    #[test]
    fn parse_nested_and_key_order() {
        let j = Json::parse(r#"{"b":1,"a":[2,{"c":"d"}]}"#).unwrap();
        let obj = match &j {
            Json::Obj(m) => m,
            _ => panic!("obj"),
        };
        assert_eq!(obj[0].0, "b");
        assert_eq!(obj[1].0, "a");
        assert_eq!(j.get("a").unwrap().as_arr().unwrap().len(), 2);
    }

    #[test]
    fn rejects_floats() {
        assert!(Json::parse("1.5").is_err());
        assert!(Json::parse("1e3").is_err());
    }

    #[test]
    fn rejects_duplicates_and_trailing() {
        assert!(Json::parse(r#"{"a":1,"a":2}"#).is_err());
        assert!(Json::parse("{} {} ").is_err());
        assert!(Json::parse(r#"{"a":01}"#).is_err());
    }

    #[test]
    fn escapes_roundtrip() {
        let s = "quote\" back\\ newline\n tab\t ctrl\u{1} uni \u{e9} emoji \u{1f600}";
        let doc = Json::Obj(vec![("k".into(), Json::Str(s.into()))]);
        let text = doc.pretty();
        let back = Json::parse(&text).unwrap();
        assert_eq!(back, doc);
    }

    #[test]
    fn unicode_escape_surrogate_pair() {
        let j = Json::parse(r#""\ud83d\ude00""#).unwrap();
        assert_eq!(j.as_str().unwrap(), "\u{1f600}");
    }

    #[test]
    fn pretty_is_stable_reparse() {
        let src = r#"{"schema":"x/v1","cases":[{"a":1,"b":"two"}],"n":-3}"#;
        let j = Json::parse(src).unwrap();
        let p = j.pretty();
        let j2 = Json::parse(&p).unwrap();
        assert_eq!(j, j2);
        assert_eq!(j2.pretty(), p);
    }

    #[test]
    fn i64_overflow_rejected() {
        assert!(Json::parse("9223372036854775808").is_err());
    }
}
