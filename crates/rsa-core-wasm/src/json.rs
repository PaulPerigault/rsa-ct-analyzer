//! The JSON that Go writes for findings, by hand to keep the `.wasm` small.

use std::fmt::Write;

use rsa_core::Finding;

/// `None` is written as `null`.
pub(crate) fn array<'a>(findings: impl Iterator<Item = Option<&'a Finding>>) -> String {
    let mut out = String::from("[");
    for (i, finding) in findings.enumerate() {
        if i > 0 {
            out.push(',');
        }
        match finding {
            Some(f) => object(&mut out, f),
            None => out.push_str("null"),
        }
    }
    out.push(']');
    out
}

/// An empty detail or evidence is left out, as `omitempty` does in Go.
fn object(out: &mut String, f: &Finding) {
    out.push_str("{\"id\":");
    string(out, f.id);
    out.push_str(",\"severity\":");
    string(out, f.severity.as_str());
    out.push_str(",\"title\":");
    string(out, &f.title);
    if !f.detail.is_empty() {
        out.push_str(",\"detail\":");
        string(out, f.detail);
    }
    if !f.evidence.is_empty() {
        out.push_str(",\"evidence\":{");
        for (i, (key, value)) in f.evidence.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            string(out, key);
            out.push(':');
            string(out, value);
        }
        out.push('}');
    }
    out.push('}');
}

fn string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            // Writing to a String cannot fail.
            '\0'..='\u{1f}' => drop(write!(out, "\\u{:04x}", u32::from(c))),
            _ => out.push(c),
        }
    }
    out.push('"');
}
