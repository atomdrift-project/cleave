//! Recover constant strings from a bounded JavaScript padded-hex XOR loop.
//!
//! The result is content evidence only: this reducer does not claim the
//! recovered text was evaluated or executed.
use regex::Regex;
use std::collections::HashMap;
use std::sync::LazyLock;
use tree_sitter::{Node, Tree};

#[allow(clippy::expect_used, reason = "the regex is a checked, fixed literal")]
static SPLIT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r#"^([A-Za-z_$][\w$]*)=([A-Za-z_$][\w$]*)\.split\(["']([^"'\\]{1,32})["']\)\.join\(["']["']\)$"#,
).expect("valid split reconstruction regex")
});
#[allow(clippy::expect_used, reason = "the regex is a checked, fixed literal")]
static EMPTY_JOIN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\.join\s*\(\s*(?:''|"")\s*\)"#).expect("valid empty join regex")
});
#[allow(clippy::expect_used, reason = "the regex is a checked, fixed literal")]
static LOOP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"^for\((?:var|let)([A-Za-z_$][\w$]*)=0;([A-Za-z_$][\w$]*)<([A-Za-z_$][\w$]*)\.length;([A-Za-z_$][\w$]*)\+=2\)\{(?:var|let|const)([A-Za-z_$][\w$]*)=parseInt\(([A-Za-z_$][\w$]*)\.substr\(([A-Za-z_$][\w$]*),2\),16\);(?:var|let|const)([A-Za-z_$][\w$]*)=([A-Za-z_$][\w$]*)\.charCodeAt\(\(([A-Za-z_$][\w$]*)/2\)%([A-Za-z_$][\w$]*)\.length\);([A-Za-z_$][\w$]*)\+=String\.fromCharCode\(([A-Za-z_$][\w$]*)\^([A-Za-z_$][\w$]*)\);?\}$",
).expect("valid padded XOR loop regex")
});

/// Returns source offset and decoded printable content, without executing JS.
pub(super) fn decode(source: &str, tree: &Tree) -> Vec<(u64, String)> {
    if source.len() > 1024 * 1024
        || !source.contains("parseInt")
        || !source.contains("charCodeAt")
        || !source.contains("fromCharCode")
        || tree.root_node().has_error()
    {
        return Vec::new();
    }
    let mut nodes = Vec::new();
    let mut pending = vec![tree.root_node()];
    while let Some(node) = pending.pop() {
        if nodes.len() >= 50_000 {
            return Vec::new();
        }
        nodes.push(node);
        let mut cursor = node.walk();
        pending.extend(node.named_children(&mut cursor));
    }
    let text = |n: Node<'_>| source.get(n.byte_range());
    let mut literals: HashMap<&str, (usize, &str)> = HashMap::new();
    let mut duplicates = std::collections::HashSet::new();
    let mut declared = std::collections::HashSet::new();
    for n in nodes.iter().filter(|n| n.kind() == "variable_declarator") {
        let Some(name) = n.child_by_field_name("name") else {
            continue;
        };
        if name.kind() != "identifier" {
            continue;
        }
        let Some(name) = text(name) else { continue };
        if !declared.insert(name) {
            duplicates.insert(name);
        }
        let Some(value) = n.child_by_field_name("value") else {
            continue;
        };
        if value.kind() != "string"
            || !n
                .parent()
                .and_then(|p| p.parent())
                .is_some_and(|p| p.kind() == "program")
        {
            continue;
        }
        let Some(raw) = text(value) else { continue };
        if raw.len() < 2 || raw.contains('\\') {
            continue;
        }
        let value = &raw[1..raw.len() - 1];
        literals.insert(name, (n.start_byte(), value));
    }
    // The reducer relies on the standard global functions and does not
    // attempt to interpret source-defined replacements.
    if declared.contains("String") || declared.contains("parseInt") {
        return Vec::new();
    }
    let mut results = Vec::new();
    for n in nodes
        .iter()
        .filter(|n| {
            n.kind() == "for_statement" && n.parent().is_some_and(|p| p.kind() == "program")
        })
        .take(16)
    {
        let Some(raw_loop) = text(*n) else { continue };
        if raw_loop.contains("//") || raw_loop.contains("/*") {
            continue;
        }
        let compact: String = raw_loop.chars().filter(|c| !c.is_whitespace()).collect();
        let Some(c) = LOOP.captures(&compact) else {
            continue;
        };
        let (idx, data, byte, key_byte, key, output) = (&c[1], &c[3], &c[5], &c[8], &c[9], &c[12]);
        if [&c[2], &c[4], &c[7], &c[10]].iter().any(|v| *v != idx)
            || &c[6] != data
            || &c[11] != key
            || &c[13] != byte
            || &c[14] != key_byte
            || duplicates.contains(data)
            || duplicates.contains(key)
            || duplicates.contains(output)
        {
            continue;
        }
        let names = [idx, data, byte, key_byte, key, output];
        if names
            .iter()
            .enumerate()
            .any(|(i, name)| names[i + 1..].contains(name))
        {
            continue;
        }
        if !literals
            .get(output)
            .is_some_and(|(offset, value)| *offset < n.start_byte() && value.is_empty())
        {
            continue;
        }
        // Whitespace normalization must not turn an identifier such as
        // `varbyte` into a fake `var byte` declaration.
        let is_decl = |statement: Node<'_>, expected: &str| {
            if !matches!(
                statement.kind(),
                "variable_declaration" | "lexical_declaration"
            ) {
                return false;
            }
            let mut cursor = statement.walk();
            let declarations: Vec<_> = statement.named_children(&mut cursor).collect();
            declarations.len() == 1
                && declarations[0].kind() == "variable_declarator"
                && declarations[0].child_by_field_name("name").and_then(text) == Some(expected)
        };
        let Some(initializer) = n.child_by_field_name("initializer") else {
            continue;
        };
        let Some(body) = n.child_by_field_name("body") else {
            continue;
        };
        let mut body_cursor = body.walk();
        let statements: Vec<_> = body.named_children(&mut body_cursor).collect();
        if !is_decl(initializer, idx)
            || statements.len() != 3
            || !is_decl(statements[0], byte)
            || !is_decl(statements[1], key_byte)
            || !statements[2].named_child(0).is_some_and(|a| {
                a.kind() == "augmented_assignment_expression"
                    && a.child_by_field_name("left").and_then(text) == Some(output)
            })
        {
            continue;
        }
        let (Some(&(data_offset, encoded)), Some(&(key_offset, key_value))) =
            (literals.get(data), literals.get(key))
        else {
            continue;
        };
        if key_value.is_empty()
            || key_value.len() > 128
            || !key_value.is_ascii()
            || data_offset >= n.start_byte()
            || key_offset >= n.start_byte()
        {
            continue;
        }
        let mut delimiter = None;
        let mut changed_key = false;
        let mut data_assignments = 0;
        for a in nodes
            .iter()
            .filter(|a| a.kind() == "assignment_expression" && a.start_byte() < n.start_byte())
        {
            let Some(left) = a.child_by_field_name("left").and_then(text) else {
                continue;
            };
            if left == key {
                changed_key = true;
            }
            if left != data {
                continue;
            }
            data_assignments += 1;
            if a.start_byte() <= data_offset
                || !a
                    .parent()
                    .and_then(|p| p.parent())
                    .is_some_and(|p| p.kind() == "program")
            {
                continue;
            }
            let Some(raw) = text(*a) else { continue };
            let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
            if let Some(split) = SPLIT.captures(&compact) {
                let exact_single = format!("'{}'", &split[3]);
                let exact_double = format!("\"{}\"", &split[3]);
                if &split[1] == data
                    && &split[2] == data
                    && EMPTY_JOIN.is_match(raw)
                    && (raw.contains(&exact_single) || raw.contains(&exact_double))
                {
                    delimiter = Some(split[3].to_owned());
                }
            }
        }
        if changed_key || data_assignments != 1 {
            continue;
        }
        let Some(delimiter) = delimiter else { continue };
        // Prior top-level code must not be able to change bindings by calling
        // arbitrary functions before this loop reconstructs the string.
        let root = tree.root_node();
        let mut cursor = root.walk();
        let safe_prefix = root
            .named_children(&mut cursor)
            .take_while(|p| p.start_byte() < n.start_byte())
            .all(|p| match p.kind() {
                "comment" | "empty_statement" => true,
                "variable_declaration" | "lexical_declaration" => {
                    let mut declarations = p.walk();
                    p.named_children(&mut declarations).all(|d| {
                        d.kind() == "variable_declarator"
                            && d.child_by_field_name("name")
                                .is_some_and(|v| v.kind() == "identifier")
                            && d.child_by_field_name("value")
                                .is_some_and(|v| v.kind() == "string")
                    })
                }
                "expression_statement" => p.named_child(0).is_some_and(|a| {
                    a.kind() == "assignment_expression"
                        && a.child_by_field_name("left").and_then(text) == Some(data)
                }),
                _ => false,
            });
        if !safe_prefix {
            continue;
        }
        let hex = encoded.replace(&delimiter, "");
        if hex.len() < 32
            || hex.len() > 262_144
            || hex.len() % 2 != 0
            || !hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            continue;
        }
        let Ok(bytes) = hex::decode(hex) else {
            continue;
        };
        let decoded: Vec<u8> = bytes
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ key_value.as_bytes()[i % key_value.len()])
            .collect();
        if !decoded
            .iter()
            .all(|b| matches!(b, b'\n' | b'\r' | b'\t' | 0x20..=0x7e))
        {
            continue;
        }
        if let Ok(value) = String::from_utf8(decoded) {
            results.push((data_offset as u64, value));
        }
    }
    results
}
