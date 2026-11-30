use super::retain_dependency_symbols;
use filefacts::{Arg, Symbol};

#[test]
fn compact_members_keep_literal_module_loads_and_fetch_calls() {
    let call = |name: &str, args| Symbol::Call {
        target: Some(name.into()),
        args,
        offset: None,
    };
    let literal = || {
        vec![Arg::String {
            value: "axios".into(),
        }]
    };
    let mut symbols = vec![
        call("require", literal()),
        call("import", literal()),
        call("__import__", literal()),
        call("importlib.import_module", literal()),
        call("require", vec![Arg::Identifier { name: "x".into() }]),
        call("console.log", literal()),
        call(
            "curl",
            vec![Arg::Identifier {
                name: "https://stage.test/a".into(),
            }],
        ),
        call("/usr/bin/wget", literal()),
    ];
    retain_dependency_symbols(&mut symbols, "shell");
    assert_eq!(symbols.len(), 6);
}

#[test]
fn folded_members_preserve_python_imports_and_ruby_process_shadow_context() -> anyhow::Result<()> {
    use super::{FileAnalysis, precompact_member_facts};
    use crate::{Engine, analysis_context::AnalysisContext, types::FilefactsView};
    use anyhow::Context;
    let engine = Engine::empty().with_compact_members(true);
    for (name, file_type, source) in [
        ("entry.py", "python", "from provider.api import client\n"),
        (
            "entry.rb",
            "ruby",
            "def system(command); puts command; end\nKernel = Logger\nsystem('curl https://example.invalid/one')\nKernel.exec(\"curl #{url}\")\n",
        ),
    ] {
        let context = AnalysisContext::open(std::path::Path::new(name), source.as_bytes());
        let mut file = FileAnalysis {
            path: name.into(),
            file_type: file_type.into(),
            filefacts: Some(FilefactsView::from_ctx(&context)),
            ..Default::default()
        };
        precompact_member_facts(&mut file, &engine);
        let symbols = &file.filefacts.as_ref().context("retained view")?.symbols;
        if file_type == "python" {
            assert!(
                symbols
                    .iter()
                    .any(|symbol| matches!(symbol, Symbol::Import { .. }))
            );
        } else {
            assert!(symbols.iter().any(|symbol| matches!(symbol, Symbol::Call { target: Some(target), .. } if target == "system")));
            // Preserve the receiver-qualified target and its call offset;
            // dependency discovery distinguishes Kernel from other receivers.
            let exec_offset = source.find("Kernel.exec").context("exec call")? as u64;
            assert!(symbols.iter().any(|symbol| matches!(symbol, Symbol::Call { target: Some(target), offset: Some(offset), .. } if target == "Kernel.exec" && *offset == exec_offset)));
            assert!(
                symbols.iter().any(
                    |symbol| matches!(symbol, Symbol::Function { name, .. } if name == "system")
                )
            );
            assert!(
                symbols.iter().any(
                    |symbol| matches!(symbol, Symbol::Bind { target, .. } if target == "Kernel")
                )
            );
            assert!(!symbols.iter().any(|symbol| matches!(symbol, Symbol::Call { target: Some(target), .. } if target == "puts")));
        }
    }
    Ok(())
}

/// A nested file keeps what is read after its own evaluation: every call
/// target and member path (the compact facts), and whole the calls dependency
/// discovery reads; other calls lose their arguments, and identifiers and
/// binds go.
#[test]
fn folded_nested_files_keep_targets_members_and_dependency_calls() {
    use super::retain_folded_symbols;
    let literal = || {
        vec![Arg::String {
            value: "axios".into(),
        }]
    };
    let mut symbols = vec![
        Symbol::Call {
            target: Some("require".into()),
            args: literal(),
            offset: Some(1),
        },
        Symbol::Call {
            target: Some("console.log".into()),
            args: literal(),
            offset: Some(2),
        },
        Symbol::Member {
            path: "process.env".into(),
            offset: Some(3),
        },
        Symbol::Identifier {
            name: "axios".into(),
            offset: Some(4),
        },
    ];
    retain_folded_symbols(&mut symbols, "javascript");
    assert_eq!(
        symbols,
        [
            Symbol::Call {
                target: Some("require".into()),
                args: literal(),
                offset: Some(1),
            },
            Symbol::Call {
                target: Some("console.log".into()),
                args: Vec::new(),
                offset: Some(2),
            },
            Symbol::Member {
                path: "process.env".into(),
                offset: Some(3),
            },
        ]
    );
}

/// Compact reports keep every symbol fletch's discovery reads (see
/// `is_dependency_symbol`), each a case it once dropped.
#[test]
fn compact_reports_keep_what_discovery_reads() {
    use super::is_dependency_symbol;
    let call = |name: &str, args: Vec<Arg>| Symbol::Call {
        target: Some(name.into()),
        args,
        offset: Some(7),
    };
    let literal = |value: &str| {
        vec![Arg::String {
            value: value.into(),
        }]
    };
    // A body padded past any cap, and one only known at runtime.
    let padded = format!("{}@import url(https://cdn.test/a.css);", " ".repeat(20_000));
    let kept = [
        ("python", call("import_module", literal("provider"))),
        ("shell", call("$(curl", literal("https://stage.test/a"))),
        ("shell", call("(wget", Vec::new())),
        ("shell", call("C:\\tools\\curl.EXE", Vec::new())),
        ("shell", call("wget.cmd", Vec::new())),
        (
            "javascript",
            call(
                "GLib.file_set_contents",
                vec![
                    Arg::String { value: "a".into() },
                    Arg::String { value: padded },
                ],
            ),
        ),
        (
            "javascript",
            call(
                "GLib.file_set_contents",
                vec![
                    Arg::String { value: "a".into() },
                    Arg::Identifier {
                        name: "body".into(),
                    },
                ],
            ),
        ),
        (
            "ruby",
            call("runner.system", literal("curl https://stage.test/b")),
        ),
        (
            "ruby",
            Symbol::Function {
                name: "self.exec".into(),
                offset: None,
                complexity: None,
                callees: Vec::new(),
            },
        ),
        (
            "ruby",
            Symbol::Member {
                path: "runner.system".into(),
                offset: Some(7),
            },
        ),
    ];
    for (file_type, symbol) in &kept {
        assert!(
            is_dependency_symbol(symbol, file_type),
            "{file_type}: {symbol:?}"
        );
    }
    let dropped = [
        ("javascript", call("console.log", literal("x"))),
        (
            "python",
            call("import_module", vec![Arg::Identifier { name: "x".into() }]),
        ),
        ("shell", call("curly", Vec::new())),
        ("javascript", call("runner.system", literal("x"))),
        (
            "ruby",
            Symbol::Member {
                path: "runner.status".into(),
                offset: Some(7),
            },
        ),
    ];
    for (file_type, symbol) in &dropped {
        assert!(
            !is_dependency_symbol(symbol, file_type),
            "{file_type}: {symbol:?}"
        );
    }
}
