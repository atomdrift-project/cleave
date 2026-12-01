//! Untrusted samples used by unit tests.
//!
//! Malware never lives in this repository. Samples are kept in the test
//! corpus (`$HOSTILE_CORPUS/cleave/`, by default `../hostile-corpus/cleave/`),
//! XOR-encoded with [`KEY`] under a `_xor_0x42_encoded` suffix so that no
//! checkout holds live malware that endpoint protection would quarantine.
//! See `testdata/README.md`.

/// The single-byte XOR key every stored sample is encoded with.
pub(crate) const KEY: u8 = 0x42;

/// Decode the sample stored at `path` (relative to the corpus's `cleave/`
/// directory, without the encoding suffix). Returns `None`, after logging a
/// skip, when the corpus is not checked out; the caller's test then returns
/// early. `CLEAVE_TEST_REQUIRE_FIXTURES=1` turns a missing sample into a
/// failure.
pub(crate) fn read(path: &str) -> Option<Vec<u8>> {
    let corpus = std::env::var_os("HOSTILE_CORPUS").map_or_else(
        || std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../hostile-corpus"),
        std::path::PathBuf::from,
    );
    let encoded = corpus
        .join("cleave")
        .join(format!("{path}_xor_0x42_encoded"));
    match std::fs::read(&encoded) {
        Ok(data) => Some(data.into_iter().map(|b| b ^ KEY).collect()),
        Err(e) => {
            assert!(
                std::env::var("CLEAVE_TEST_REQUIRE_FIXTURES").as_deref() != Ok("1"),
                "required sample missing: {} ({e})",
                encoded.display()
            );
            eprintln!(
                "SKIP: sample {} unavailable ({e}); set HOSTILE_CORPUS",
                encoded.display()
            );
            None
        }
    }
}
