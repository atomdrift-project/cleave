use super::find_metadata_path_content_rules;
use crate::composite_rules::{
    CompositeTrait, Condition, KvQuery, PathQuery, TextQuery, TraitDefinition,
};

fn atom(id: &str, condition: Condition) -> TraitDefinition {
    TraitDefinition {
        id: id.to_string(),
        r#if: condition,
        ..Default::default()
    }
}

fn composite(id: &str, all: Vec<Condition>) -> CompositeTrait {
    CompositeTrait {
        id: id.to_string(),
        all: Some(all),
        ..Default::default()
    }
}

fn basename() -> Condition {
    Condition::Path(PathQuery {
        basename: true,
        exact: Some("package.json".to_string()),
        ..Default::default()
    })
}

fn text() -> Condition {
    Condition::Text(TextQuery {
        substr: Some(".json".to_string()),
        ..Default::default()
    })
}

fn field(path: &str) -> Condition {
    Condition::Kv(KvQuery {
        path: path.to_string(),
        ..Default::default()
    })
}

fn reference(id: &str) -> Condition {
    Condition::Trait { id: id.to_string() }
}

#[test]
fn path_rules_may_read_only_the_scanned_path() {
    let traits = [
        atom("metadata/path/base/identity::package-json", basename()),
        atom("metadata/path/ext/identity::stem", field("file.stem")),
        atom("metadata/path::root", basename()),
        atom("metadata/path/ext/identity::json-word", text()),
        atom("metadata/path::root-text", text()),
        atom("metadata/path/base/identity::manifest-field", field("name")),
        // Outside metadata/path a text atom is someone else's business.
        atom(
            "metadata/lang/source/literal/string/term::json-word",
            text(),
        ),
    ];
    let composites = [
        composite(
            "metadata/path/base/identity::by-reference",
            vec![reference("metadata/magic/identity::elf"), basename()],
        ),
        composite(
            "metadata/path/dir/component::inline-text",
            vec![basename(), text()],
        ),
    ];
    assert_eq!(
        find_metadata_path_content_rules(&traits, &composites),
        vec![
            "metadata/path/base/identity::manifest-field",
            "metadata/path/dir/component::inline-text",
            "metadata/path/ext/identity::json-word",
            "metadata/path::root-text",
        ]
    );
}

#[test]
fn suppressors_may_read_content() {
    let mut rule = atom("metadata/path/base/identity::guarded", basename());
    rule.unless = Some(vec![text()]);
    assert!(find_metadata_path_content_rules(&[rule], &[]).is_empty());
}
