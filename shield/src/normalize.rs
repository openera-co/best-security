//! Canonicalisation. Attackers hide payloads behind encodings (URL, double URL,
//! %uXXXX, HTML entities, JS escapes, overlong UTF-8, full-width Unicode, SQL
//! comments, shell quoting). Everything is peeled back to one canonical form
//! before any rule looks at it, so one rule covers every encoding of an attack.

fn hexval(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some((b - b'0') as u32),
        b'a'..=b'f' => Some((b - b'a' + 10) as u32),
        b'A'..=b'F' => Some((b - b'A' + 10) as u32),
        _ => None,
    }
}

fn hexn(s: &[u8]) -> Option<u32> {
    if s.is_empty() {
        return None;
    }
    let mut v = 0u32;
    for &b in s {
        v = v.checked_mul(16)?.checked_add(hexval(b)?)?;
    }
    Some(v)
}

fn push_char(out: &mut Vec<u8>, cp: u32) {
    if let Some(c) = char::from_u32(cp) {
        let mut buf = [0u8; 4];
        out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
    }
}

/// Overlong UTF-8 (`%c0%af` == '/') is rejected by modern decoders but has
/// been accepted by real servers; fold it to the ASCII it pretends to be.
fn fix_overlong(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    let cont = |x: u8| (0x80..=0xBF).contains(&x);
    while i < b.len() {
        let c = b[i];
        if (c == 0xC0 || c == 0xC1) && i + 1 < b.len() && cont(b[i + 1]) {
            let cp = (((c & 0x1F) as u32) << 6) | (b[i + 1] & 0x3F) as u32;
            if cp != 0 {
                out.push(cp as u8);
            }
            i += 2;
            continue;
        }
        if c == 0xE0 && i + 2 < b.len() && (0x80..=0x9F).contains(&b[i + 1]) && cont(b[i + 2]) {
            let cp = (((c & 0x0F) as u32) << 12) | (((b[i + 1] & 0x3F) as u32) << 6) | (b[i + 2] & 0x3F) as u32;
            if cp < 0x80 && cp != 0 {
                out.push(cp as u8);
            }
            i += 3;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

pub fn percent_decode(input: &str) -> String {
    let b = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'%' {
            if i + 6 <= b.len() && (b[i + 1] == b'u' || b[i + 1] == b'U') {
                if let Some(cp) = hexn(&b[i + 2..i + 6]) {
                    push_char(&mut out, cp);
                    i += 6;
                    continue;
                }
            }
            if i + 3 <= b.len() {
                if let Some(v) = hexn(&b[i + 1..i + 3]) {
                    out.push(v as u8);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(if c == b'+' { b' ' } else { c });
        i += 1;
    }
    String::from_utf8_lossy(&fix_overlong(&out)).into_owned()
}

fn named_entity(name: &str) -> Option<char> {
    Some(match name {
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        "amp" => '&',
        "colon" => ':',
        "semi" => ';',
        "lpar" => '(',
        "rpar" => ')',
        "sol" => '/',
        "bsol" => '\\',
        "tab" => '\t',
        "newline" => '\n',
        "nbsp" => ' ',
        "grave" => '`',
        "equals" => '=',
        "dollar" => '$',
        "period" => '.',
        "excl" => '!',
        "num" => '#',
        "percnt" => '%',
        "lbrace" | "lcub" => '{',
        "rbrace" | "rcub" => '}',
        "lsqb" | "lbrack" => '[',
        "rsqb" | "rbrack" => ']',
        "vert" | "verbar" => '|',
        _ => return None,
    })
}

pub fn html_decode(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '&' {
            if i + 1 < chars.len() && chars[i + 1] == '#' {
                let (radix, start) = if i + 2 < chars.len() && (chars[i + 2] == 'x' || chars[i + 2] == 'X') {
                    (16, i + 3)
                } else {
                    (10, i + 2)
                };
                let mut j = start;
                while j < chars.len() && j - start < 10 && chars[j].is_digit(radix) {
                    j += 1;
                }
                if j > start {
                    let num: String = chars[start..j].iter().collect();
                    if let Some(c) = u32::from_str_radix(&num, radix).ok().and_then(char::from_u32) {
                        out.push(c);
                        if j < chars.len() && chars[j] == ';' {
                            j += 1;
                        }
                        i = j;
                        continue;
                    }
                }
            } else {
                let mut j = i + 1;
                while j < chars.len() && j - i <= 8 && chars[j].is_ascii_alphabetic() {
                    j += 1;
                }
                let name: String = chars[i + 1..j].iter().collect::<String>().to_ascii_lowercase();
                if let Some(c) = named_entity(&name) {
                    out.push(c);
                    if j < chars.len() && chars[j] == ';' {
                        j += 1;
                    }
                    i = j;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// `<`, `\u{3c}`, `\x3c` style escapes (JS, JSON, Python, shells).
pub fn escape_decode(s: &str) -> String {
    if !s.contains('\\') {
        return s.to_string();
    }
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            let n = b[i + 1];
            if n == b'u' || n == b'U' {
                if i + 2 < b.len() && b[i + 2] == b'{' {
                    if let Some(end) = b[i + 3..].iter().position(|&x| x == b'}') {
                        if let Some(cp) = hexn(&b[i + 3..i + 3 + end]) {
                            push_char(&mut out, cp);
                            i += 4 + end;
                            continue;
                        }
                    }
                } else if i + 6 <= b.len() {
                    if let Some(cp) = hexn(&b[i + 2..i + 6]) {
                        push_char(&mut out, cp);
                        i += 6;
                        continue;
                    }
                }
            } else if (n == b'x' || n == b'X') && i + 4 <= b.len() {
                if let Some(v) = hexn(&b[i + 2..i + 4]) {
                    out.push(v as u8);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Full-width forms, look-alike quotes, invisible characters.
pub fn unicode_fold(s: &str) -> String {
    if s.is_ascii() {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        let cp = c as u32;
        match cp {
            0xFF01..=0xFF5E => out.push(char::from_u32(cp - 0xFEE0).unwrap_or(c)),
            0x200B..=0x200F | 0x2060..=0x2064 | 0xFEFF | 0x00AD | 0x180E => {}
            0x00A0 | 0x2000..=0x200A | 0x202F | 0x205F | 0x3000 => out.push(' '),
            0x2018 | 0x2019 | 0x201B | 0x02BC | 0x02B9 | 0x2032 => out.push('\''),
            0x201C | 0x201D | 0x201F | 0x2033 => out.push('"'),
            0xFE64 | 0x2039 | 0x2329 | 0x27E8 => out.push('<'),
            0xFE65 | 0x203A | 0x232A | 0x27E9 => out.push('>'),
            0x2215 | 0x2044 => out.push('/'),
            0x2216 | 0xFE68 => out.push('\\'),
            _ => out.push(c),
        }
    }
    out
}

/// Peel every layer of encoding until the string stops changing.
pub fn decode_all(raw: &str) -> String {
    let mut cur = raw.to_string();
    for _ in 0..8 {
        let next = escape_decode(&html_decode(&percent_decode(&unicode_fold(&cur))));
        if next == cur {
            break;
        }
        cur = next;
    }
    cur
}

/// Remove `/* ... */` comments. MySQL `/*!50000 ... */` comments are
/// *executed*, so their content is kept.
fn strip_comments(s: &str, repl: &str) -> String {
    if !s.contains("/*") {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find("/*") {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 2..];
        let end = after.find("*/");
        if let Some(stripped) = after.strip_prefix('!') {
            let body_end = end.map(|e| e - 1).unwrap_or(stripped.len());
            let body = stripped[..body_end].trim_start_matches(|c: char| c.is_ascii_digit());
            out.push(' ');
            out.push_str(body);
            out.push(' ');
        } else {
            out.push_str(repl);
        }
        rest = match end {
            Some(e) => &after[e + 2..],
            None => "",
        };
    }
    out.push_str(rest);
    out
}

fn collapse_ws(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut last_space = true;
    for c in s.chars() {
        if c.is_whitespace() {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
        } else if c.is_control() {
            // null bytes and friends are dropped: `uni\0on` -> `union`
        } else {
            out.push(c);
            last_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// The main view rules run against: decoded, lower-case, comments become
/// spaces, whitespace collapsed.
pub fn canonical(decoded: &str) -> String {
    collapse_ws(&strip_comments(&decoded.to_lowercase(), " "))
}

/// A second "shell / glued-together" view: comments vanish, quote and
/// escape characters that shells and SQL concatenation ignore are removed,
/// and line breaks become command separators. `c'a't fl\ag` -> `cat flag`.
pub fn fold(decoded: &str) -> String {
    let low = strip_comments(&decoded.to_lowercase(), "");
    let low = low.replace("$@", "").replace("$*", "");
    let mut out = String::with_capacity(low.len());
    for c in low.chars() {
        match c {
            '\'' | '"' | '\\' | '^' => {}
            '\n' | '\r' => out.push_str(" ; "),
            _ => out.push(c),
        }
    }
    collapse_ws(&out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canon(s: &str) -> String {
        canonical(&decode_all(s))
    }

    #[test]
    fn peels_layers() {
        assert_eq!(canon("%2527%2520OR%25201%253D1"), "' or 1=1");
        assert_eq!(canon("&#x3c;script&#62;"), "<script>");
        assert_eq!(canon("\\u003cscript\\x3e"), "<script>");
        assert_eq!(canon("%u003cscript%u003e"), "<script>");
        assert_eq!(canon("..%c0%af..%c0%afetc"), "../../etc");
        assert_eq!(canon("＜ｓｃｒｉｐｔ＞"), "<script>");
        assert_eq!(canon("UN/**/ION/**/SELECT"), "un ion select");
        assert_eq!(canon("/*!50000UNION*/ SELECT"), "union select");
        assert_eq!(fold(&decode_all("c'a't%20fl\\ag")), "cat flag");
        assert_eq!(fold(&decode_all("1%0aid")), "1 ; id");
    }
}
