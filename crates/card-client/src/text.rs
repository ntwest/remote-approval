/// One character as the plugin shows it: control characters (C0 and C1) as `\xNN`, bidirectional
/// marks and zero-width or other format characters as `\uNNNN`, anything else unchanged.
fn escape_char(c: char, out: &mut String) {
    use std::fmt::Write;
    let code = u32::from(c);
    if code < 0x20 || (0x7f..=0x9f).contains(&code) {
        let _ = write!(out, "\\x{code:02x}");
    } else if matches!(
        code,
        0x200b..=0x200f | 0x202a..=0x202e | 0x2060..=0x2069 | 0xfeff | 0x061c
    ) {
        let _ = write!(out, "\\u{code:04x}");
    } else {
        out.push(c);
    }
}

/// A finished `\xNN` or `\uNNNN` escape, lowercase, as [`escape_char`] writes them. An uppercase
/// or short sequence is ordinary text, matching the plugin.
fn escape_prefix_len(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let hex = |c: u8| c.is_ascii_digit() || (b'a'..=b'f').contains(&c);
    if bytes.len() >= 4 && bytes[0] == b'\\' && bytes[1] == b'x' && hex(bytes[2]) && hex(bytes[3]) {
        return Some(4);
    }
    if bytes.len() >= 6
        && bytes[0] == b'\\'
        && bytes[1] == b'u'
        && bytes[2..6].iter().all(|c| hex(*c))
    {
        return Some(6);
    }
    None
}

/// Characters in `text`, counting one escape sequence as one character.
fn logical_len(text: &str) -> usize {
    let mut count = 0;
    let mut rest = text;
    while !rest.is_empty() {
        count += 1;
        let step = escape_prefix_len(rest)
            .unwrap_or_else(|| rest.chars().next().map_or(1, char::len_utf8));
        rest = &rest[step..];
    }
    count
}

/// Copies escape sequences through and escapes any raw special, so a second pass does not grow
/// a text this function already produced.
fn rewrite_keeping_escapes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        if let Some(len) = escape_prefix_len(rest) {
            out.push_str(&rest[..len]);
            rest = &rest[len..];
        } else {
            let Some(c) = rest.chars().next() else {
                break;
            };
            escape_char(c, &mut out);
            rest = &rest[c.len_utf8()..];
        }
    }
    out
}

/// The kept text and the original count, when `text` already ends in a well-formed marker.
fn split_marker(text: &str) -> Option<(&str, u64)> {
    let (kept, tail) = text.rsplit_once("\u{2026} ")?;
    let digits = tail.strip_suffix(" more characters")?;
    if (1..=12).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit()) {
        digits.parse().ok().map(|n| (kept, n))
    } else {
        None
    }
}

/// Text cleaned the way the auth-cards plugin cleans every value before showing it: control
/// characters (C0 and C1) as `\xNN`, bidirectional marks and zero-width or other format
/// characters as `\uNNNN`, at most 512 characters with a count of the rest, so a value can
/// neither hide text nor reorder what is shown. A second pass keeps that result: a well-formed
/// marker stays, and an escaped text of at most 512 characters is not cut just because the
/// escapes made it longer. Anything shown outside a card, such as a notification, goes through
/// this too.
#[must_use]
pub fn clean_text(text: &str) -> String {
    use std::fmt::Write;
    const MAX_TEXT: usize = 512;
    if let Some((kept, rest)) = split_marker(text)
        && logical_len(kept) <= MAX_TEXT
    {
        let mut out = rewrite_keeping_escapes(kept);
        let _ = write!(out, "… {rest} more characters");
        return out;
    }
    let logical = logical_len(text);
    if logical < text.chars().count() && logical <= MAX_TEXT {
        return rewrite_keeping_escapes(text);
    }
    let mut out = String::new();
    let mut chars = text.chars();
    for c in chars.by_ref().take(MAX_TEXT) {
        escape_char(c, &mut out);
    }
    let rest = chars.count();
    if rest > 0 {
        let _ = write!(out, "… {rest} more characters");
    }
    out
}
