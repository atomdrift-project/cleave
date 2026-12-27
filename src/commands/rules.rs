//! `cleave rules`: install and inspect rules, and build the `rules.source` and
//! `rules.compiled` files pulsar publishes.
//!
//! The formats live in `source_pack` and `compiled_rules`; this is the one
//! place outside the library that writes them, so the publisher never
//! implements them a second time.

use anyhow::{Context, Result, bail};
use std::path::Path;

/// Every rule source under `traits_dir`, plus its top-level `LICENSE` when
/// present, with each file's modification time.
fn source_entries(traits_dir: &Path) -> Result<Vec<crate::source_pack::Entry>> {
    let mut entries: Vec<crate::source_pack::Entry> =
        crate::rule_sources::RuleSources::fresh(traits_dir)?
            .files()
            .iter()
            .filter(|file| crate::source_pack::is_rule_source(&file.relative_path))
            .map(|file| crate::source_pack::Entry {
                path: file.relative_path.clone(),
                bytes: file.bytes.to_vec(),
                mtime: file
                    .modified
                    .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_secs()),
            })
            .collect();
    if let Some(license) = crate::source_pack::license_entry(traits_dir, None)? {
        entries.push(license);
    }
    Ok(entries)
}

/// Build from the traits tree at `traits_dir` its `rules.source` (at `source`)
/// and/or its `rules.compiled` (at `compiled`). Returns a summary line per
/// file written; the compiled one carries `version` and `content_sha256` for
/// the publisher's cross-check.
pub fn pack(
    traits_dir: &Path,
    source: Option<&Path>,
    compiled: Option<&Path>,
    commit: &str,
) -> Result<String> {
    if source.is_none() && compiled.is_none() {
        bail!("nothing to write: pass --source, --compiled, or both");
    }
    if !traits_dir.is_dir() {
        bail!("{} is not a directory", traits_dir.display());
    }
    let entries = source_entries(traits_dir)?;
    let mut out = String::new();
    if let Some(compiled) = compiled {
        let mut set = crate::capabilities::CapabilityMapper::compile(traits_dir)
            .with_context(|| format!("compiling {}", traits_dir.display()))?;
        let malformed: Vec<&str> = set
            .skipped
            .iter()
            .filter(|file| !file.unknown)
            .map(|file| file.error.as_str())
            .collect();
        if !malformed.is_empty() {
            bail!(
                "{} trait file(s) did not parse; refusing to publish compiled rules without them:\n{}",
                malformed.len(),
                malformed.join("\n")
            );
        }
        // Files for a newer build are left out, as this build's clients leave
        // them out, and recorded. That record is part of the digest, so the
        // publisher sees that a build which knows them compiles differently.
        let root = format!("{}/", traits_dir.display());
        for file in &mut set.skipped {
            file.error = file.error.replace(&root, "");
        }
        let embedded: Vec<_> = entries
            .iter()
            .filter(|e| crate::compiled_rules::read_without_compiling(&e.path, &e.bytes))
            .cloned()
            .collect();
        // What a client's first run would derive from these rules' patterns
        // building its match indexes, and the whole-set structures every run
        // builds, computed once here instead.
        let mapper = crate::capabilities::CapabilityMapper::from_rule_set(set.clone(), traits_dir);
        let derivations =
            crate::capabilities::derivation_memo::recorded(|| mapper.warm_every_file_type())
                .context("encoding the rules' derivations")?;
        let tables = crate::capabilities::RuleTables::of(&mapper)?.encode()?;
        drop(mapper);
        let digest = crate::compiled_rules::write(
            compiled,
            traits_dir,
            &set,
            commit,
            Some(embedded),
            Some(&tables),
            Some((
                crate::capabilities::derivation_memo::REGEX_VERSION,
                &derivations,
            )),
            crate::source_pack::PUBLISH_LEVEL,
        )?;
        out.push_str(&format!(
            "compiled {} version={} content_sha256={digest} traits={} composites={} skipped_files={}\n",
            compiled.display(),
            crate::compiled_rules::COMPILED_VERSION,
            set.traits.len(),
            set.composites.len(),
            set.skipped.len()
        ));
    }
    if let Some(source) = source {
        let count = entries.len();
        crate::source_pack::write_path(source, entries, crate::source_pack::PUBLISH_LEVEL)?;
        out.push_str(&format!("source {} files={count}\n", source.display()));
    }
    Ok(out)
}

/// Write a readable copy of a `rules.source` (its rule tree) or a
/// `rules.compiled` (one JSON-lines file per group, plus its embedded sources)
/// into `dir`, which must not exist yet.
pub fn unpack(file: &Path, dir: &Path) -> Result<String> {
    if std::fs::symlink_metadata(dir).is_ok() {
        bail!("{} already exists", dir.display());
    }
    let mut magic = [0u8; 8];
    std::io::Read::read_exact(
        &mut std::fs::File::open(file).with_context(|| format!("opening {}", file.display()))?,
        &mut magic,
    )
    .with_context(|| format!("reading {}", file.display()))?;
    std::fs::create_dir_all(dir)?;
    let written = if &magic == b"CLVSRC01" {
        let unpacked = crate::source_pack::read_path(file)?;
        for entry in &unpacked.entries {
            let path = dir.join(&entry.path);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&path, &entry.bytes)?;
        }
        unpacked.entries.len()
    } else {
        crate::compiled_rules::CompiledRules::open(file)?.unpack_to(dir)?
    };
    Ok(format!(
        "unpacked {} files into {}\n",
        written,
        dir.display()
    ))
}

/// The compiled rules version this build reads and writes.
#[must_use]
pub fn compiled_version() -> u32 {
    crate::compiled_rules::COMPILED_VERSION
}

/// One line per feed installed on this host, `*` marking the rules in use.
#[must_use]
pub fn list() -> String {
    use crate::feed::Feed;
    use crate::traits_repo::{Edition, has_installed, installed_dir};
    let current = Edition::current();
    let mut out = String::new();
    for feed in Feed::ALL {
        let mark = if current == Edition::Feed(feed) {
            '*'
        } else {
            ' '
        };
        let dir = installed_dir(feed);
        let state = match crate::rule_update::installed(&dir) {
            Some(installed) if crate::source_pack::is_packed_root(&dir) => format!(
                "{} {}  {}",
                installed.commit.get(..9).unwrap_or(&installed.commit),
                installed.date,
                installed_state(&dir, &installed.commit)
            ),
            _ if has_installed(feed) => "older layout; repacked on next use".to_string(),
            _ => "not installed".to_string(),
        };
        out.push_str(&format!("{mark} {:<10} {state}\n", feed.slug()));
    }
    if let Edition::Checkout(dir) = current {
        out.push_str(&format!(
            "* checkout   {} {}\n",
            crate::traits_repo::version().unwrap_or_default(),
            dir.display()
        ));
    }
    out
}

/// The rules in use, and the compiled rules version this build reads.
#[must_use]
pub fn version() -> String {
    let edition = crate::traits_repo::Edition::current();
    let Some(version) = crate::traits_repo::version() else {
        let state = match edition {
            crate::traits_repo::Edition::Feed(feed) if crate::traits_repo::has_installed(feed) => {
                "older layout; repacked on next use"
            }
            _ => "not installed",
        };
        return format!("{edition}: {state}; compiled v{}\n", compiled_version());
    };
    let date = crate::traits_repo::try_resolve()
        .ok()
        .and_then(|dir| crate::rule_update::installed(&dir))
        .map(|installed| format!(" {}", installed.date))
        .unwrap_or_default();
    format!(
        "{edition} {version}{date}; compiled v{}\n",
        compiled_version()
    )
}

/// What `dir` holds and whether this build loads it fast, for [`list`].
fn installed_state(dir: &Path, commit: &str) -> String {
    let compiled =
        crate::compiled_rules::CompiledRules::open(&dir.join(crate::compiled_rules::COMPILED_FILE));
    let source = crate::source_pack::has_source(dir);
    match compiled {
        Ok(c) if c.version() == compiled_version() && c.commit() == commit => {
            format!("compiled v{} (fast)", c.version())
        }
        Ok(c) if source => format!(
            "source; compiled v{} is for another version of cleave",
            c.version()
        ),
        Ok(c) => format!(
            "compiled v{} only, for another version of cleave; next use fetches the source",
            c.version()
        ),
        Err(_) => "source (compiled locally on first use)".to_string(),
    }
}
