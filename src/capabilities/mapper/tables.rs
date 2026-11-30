//! The structures a run reads over the whole rule set, whatever file types it
//! evaluates, stored as tables (PACK_PLAN phase 4b).
//!
//! They must be computed over every rule: built from the rules of one file
//! type, a member of a zip would lose a trait an archive-scope composite
//! pools. `rules pack` computes them once with the mapper's own builders and
//! writes them into `rules.compiled`; a process that loads them seeds the
//! mapper with them instead of building. Each table is the structure in
//! canonical form (sorted), so equal rules give equal bytes, which the
//! compiled file's content digest relies on.
//!
//! The tables name the same rule ids over and over, so every string is
//! stored once, in a sorted table, and the tables refer to it by number:
//! three times less to decompress, and nothing to decode per string until a
//! structure takes it. Seeding rebuilds the structures in parallel.

use super::CapabilityMapper;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

/// A [`super::TraitRefIndex`]'s sets, sorted.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct RefTable {
    pub(super) exact: Vec<String>,
    pub(super) short: Vec<String>,
    pub(super) dirs: Vec<String>,
}

/// A string's number in [`Strings`].
type Sym = u32;

/// Distinct strings in sorted order: one buffer and where each one ends.
#[derive(Debug, Default, PartialEq)]
struct Strings {
    blob: Vec<u8>,
    ends: Vec<u32>,
}

/// String `sym` of the table `blob` and `ends` describe.
fn string_at<'a>(blob: &'a [u8], ends: &[u32], sym: Sym) -> Result<&'a str> {
    let i = sym as usize;
    let end = *ends.get(i).context("string number out of range")? as usize;
    let start = if i == 0 { 0 } else { ends[i - 1] as usize };
    let bytes = blob.get(start..end).context("string out of range")?;
    std::str::from_utf8(bytes).context("string is not UTF-8")
}

impl Strings {
    fn get(&self, sym: Sym) -> Result<&str> {
        string_at(&self.blob, &self.ends, sym)
    }

    fn owned(&self, syms: &[Sym]) -> Result<Vec<String>> {
        syms.iter()
            .map(|&s| self.get(s).map(str::to_owned))
            .collect()
    }
}

/// Assigns each distinct string its [`Sym`]: its place in sorted order.
struct Interner(std::collections::BTreeMap<String, Sym>);

impl Interner {
    fn new<'a>(all: impl IntoIterator<Item = &'a String>) -> Self {
        let distinct: std::collections::BTreeSet<&String> = all.into_iter().collect();
        Self(
            distinct
                .into_iter()
                .enumerate()
                .map(|(sym, s)| (s.clone(), sym as Sym))
                .collect(),
        )
    }

    fn sym(&self, s: &str) -> Sym {
        self.0[s]
    }

    fn syms(&self, strings: &[String]) -> Vec<Sym> {
        strings.iter().map(|s| self.sym(s)).collect()
    }

    fn into_strings(self) -> Strings {
        let mut strings = Strings::default();
        for s in self.0.into_keys() {
            strings.blob.extend_from_slice(s.as_bytes());
            strings.ends.push(strings.blob.len() as u32);
        }
        strings
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct SymRefs {
    exact: Vec<Sym>,
    short: Vec<Sym>,
    dirs: Vec<Sym>,
}

impl SymRefs {
    fn of(table: &RefTable, interner: &Interner) -> Self {
        Self {
            exact: interner.syms(&table.exact),
            short: interner.syms(&table.short),
            dirs: interner.syms(&table.dirs),
        }
    }

    fn index(&self, strings: &Strings) -> Result<super::TraitRefIndex> {
        Ok(super::TraitRefIndex::from_table(RefTable {
            exact: strings.owned(&self.exact)?,
            short: strings.owned(&self.short)?,
            dirs: strings.owned(&self.dirs)?,
        }))
    }
}

/// Everything but the strings, which are stored ahead of it.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Body {
    ends: Vec<u32>,
    doomed: super::doomed_skip::DoomedTable,
    proximity: SymRefs,
    trait_refs: SymRefs,
    container_refs: SymRefs,
    unless: Vec<(Sym, bool, usize)>,
    /// Every composite's id, by index.
    composite_ids: Vec<Sym>,
    /// Every trait's id, by index: a subset load's `TraitIdMap`.
    trait_ids: Vec<Sym>,
    gate_by_reference: Vec<(Sym, Vec<usize>)>,
    gate_unconditional: Vec<u64>,
    kv_siblings: Vec<String>,
    /// JSON: a path query's serde form skips absent fields, which bincode
    /// cannot read back. There are a few hundred.
    path_inputs: String,
}

#[derive(Debug, PartialEq)]
pub(crate) struct Tables {
    blob: Vec<u8>,
    body: Body,
}

/// Largest tables read back. The installed rules can be replaced by anyone
/// who can write the rules directory, so a length prefix must not allocate
/// without bound.
const MAX_BYTES: usize = 256 << 20;

fn config() -> impl bincode::config::Config {
    bincode::config::standard().with_limit::<MAX_BYTES>()
}

impl Tables {
    /// Every table, from `mapper`'s rules, built as an analysis builds them.
    pub(crate) fn of(mapper: &CapabilityMapper) -> Result<Self> {
        let gate = mapper
            .composite_ref_gate
            .get_or_init(|| {
                super::evaluate_composites::CompositeRefGate::build(mapper.rules.all_composites())
            })
            .to_table();
        let proximity = mapper.proximity_ref_index().to_table();
        let trait_refs = mapper.trait_ref_index().to_table();
        let container_refs = mapper.container_ref_index().to_table();
        let unless = mapper.unless_index().to_table();
        let composite_ids: Vec<String> = mapper
            .rules
            .all_composites()
            .iter()
            .map(|rule| rule.id.clone())
            .collect();
        let trait_ids: Vec<String> = mapper
            .rules
            .all_traits()
            .iter()
            .map(|rule| rule.id.clone())
            .collect();
        let interner = Interner::new(
            [&proximity, &trait_refs, &container_refs]
                .into_iter()
                .flat_map(|t| t.exact.iter().chain(&t.short).chain(&t.dirs))
                .chain(unless.iter().map(|(id, _, _)| id))
                .chain(&composite_ids)
                .chain(&trait_ids)
                .chain(gate.by_reference.iter().map(|(id, _)| id)),
        );
        let mut body = Body {
            ends: Vec::new(),
            doomed: mapper.doomed_skip_index().to_table(),
            proximity: SymRefs::of(&proximity, &interner),
            trait_refs: SymRefs::of(&trait_refs, &interner),
            container_refs: SymRefs::of(&container_refs, &interner),
            unless: unless
                .iter()
                .map(|(id, composite, idx)| (interner.sym(id), *composite, *idx))
                .collect(),
            composite_ids: interner.syms(&composite_ids),
            trait_ids: interner.syms(&trait_ids),
            gate_by_reference: gate
                .by_reference
                .iter()
                .map(|(id, rules)| (interner.sym(id), rules.clone()))
                .collect(),
            gate_unconditional: gate.unconditional,
            kv_siblings: mapper.kv_sibling_basenames().iter().cloned().collect(),
            path_inputs: serde_json::to_string(mapper.path_inputs())?,
        };
        let strings = interner.into_strings();
        body.ends = strings.ends;
        Ok(Self {
            blob: strings.blob,
            body,
        })
    }

    /// Give `mapper` these tables in place of building them, each structure
    /// rebuilt on its own thread. A structure it already holds is kept.
    pub(crate) fn seed(self, mapper: &CapabilityMapper) -> Result<()> {
        let Self { blob, body } = self;
        let strings = Strings {
            blob,
            ends: body.ends,
        };
        let strings = &strings;
        let ((proximity, trait_refs), (container_refs, (unless, rest))) = rayon::join(
            || {
                rayon::join(
                    || body.proximity.index(strings),
                    || body.trait_refs.index(strings),
                )
            },
            || {
                rayon::join(
                    || body.container_refs.index(strings),
                    || {
                        rayon::join(
                            || -> Result<super::UnlessIndex> {
                                let entries = body
                                    .unless
                                    .iter()
                                    .map(|&(sym, composite, idx)| {
                                        Ok((strings.get(sym)?.to_owned(), composite, idx))
                                    })
                                    .collect::<Result<_>>()?;
                                Ok(super::UnlessIndex::from_table(entries))
                            },
                            || -> Result<_> {
                                let composite_ids: rustc_hash::FxHashMap<String, usize> = body
                                    .composite_ids
                                    .iter()
                                    .enumerate()
                                    .map(|(idx, &sym)| Ok((strings.get(sym)?.to_owned(), idx)))
                                    .collect::<Result<_>>()?;
                                let by_reference = body
                                    .gate_by_reference
                                    .into_iter()
                                    .map(|(sym, rules)| Ok((strings.get(sym)?.to_owned(), rules)))
                                    .collect::<Result<_>>()?;
                                let gate = super::evaluate_composites::CompositeRefGate::from_table(
                                    super::evaluate_composites::GateTable {
                                        by_reference,
                                        unconditional: body.gate_unconditional,
                                    },
                                );
                                Ok((composite_ids, gate))
                            },
                        )
                    },
                )
            },
        );
        let (composite_ids, gate) = rest?;
        let path_inputs =
            serde_json::from_str(&body.path_inputs).context("reading the path inputs table")?;
        let _ = mapper
            .doomed_skip
            .set(super::doomed_skip::DoomedSkipIndex::from_table(body.doomed));
        let _ = mapper.proximity_refs.set(proximity?);
        let _ = mapper.trait_ref_index.set(trait_refs?);
        let _ = mapper.container_ref_index.set(container_refs?);
        let _ = mapper.unless_index.set(unless?);
        let _ = mapper.composite_id_index.set(composite_ids);
        let _ = mapper.composite_ref_gate.set(gate);
        let _ = mapper
            .kv_sibling_basenames
            .set(body.kv_siblings.into_iter().collect());
        let _ = mapper.path_inputs.set(path_inputs);
        Ok(())
    }

    /// Every trait's id mapped to its load-order index, as a load of every
    /// rule builds it, for a load of some.
    pub(crate) fn trait_id_map(&self) -> Result<super::TraitIdMap> {
        self.body
            .trait_ids
            .iter()
            .enumerate()
            .map(|(idx, &sym)| Ok((string_at(&self.blob, &self.body.ends, sym)?.into(), idx)))
            .collect()
    }

    /// The strings' length, the strings, then the rest.
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let body =
            bincode::serde::encode_to_vec(&self.body, config()).context("encoding rule tables")?;
        let mut out = Vec::with_capacity(8 + self.blob.len() + body.len());
        out.extend_from_slice(&(self.blob.len() as u64).to_le_bytes());
        out.extend_from_slice(&self.blob);
        out.extend_from_slice(&body);
        Ok(out)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        let (len, rest) = bytes
            .split_first_chunk::<8>()
            .context("rule tables too short")?;
        let len = usize::try_from(u64::from_le_bytes(*len))?;
        ensure!(len <= rest.len(), "rule tables truncated");
        let (blob, body) = rest.split_at(len);
        let (body, _) =
            bincode::serde::decode_from_slice(body, config()).context("decoding rule tables")?;
        Ok(Self {
            blob: blob.to_vec(),
            body,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tables written and read back seed a mapper that yields the same tables:
    /// every structure survives its canonical form.
    #[test]
    #[allow(clippy::expect_used)]
    fn tables_round_trip_through_a_mapper() {
        let root =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/compiled_rules");
        let set = CapabilityMapper::compile(&root).expect("fixture compiles");
        let built = CapabilityMapper::from_rule_set(set.clone(), &root);
        let tables = Tables::of(&built).expect("tables");
        let bytes = tables.encode().expect("encode");
        let seeded = CapabilityMapper::from_rule_set(set, &root);
        Tables::decode(&bytes)
            .expect("decode")
            .seed(&seeded)
            .expect("seed");
        assert_eq!(Tables::of(&seeded).expect("tables"), tables);
    }

    /// A string number past the table is an error, not a panic.
    #[test]
    fn out_of_range_strings_are_refused() {
        let strings = Strings {
            blob: b"ab".to_vec(),
            ends: vec![1, 2],
        };
        assert_eq!(strings.get(1).ok(), Some("b"));
        assert!(strings.get(2).is_err());
    }
}
