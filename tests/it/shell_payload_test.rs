//! Self-extracting shell scripts: the archive a Makeself installer (or a
//! hand-rolled `tail -n +N "$0" | tar xz` dropper) carries past its text is
//! unpacked, and its members are analyzed as leaves of the script.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Write;

const MAKESELF_HEADER: &str = "#!/bin/sh\n\
# This script was generated using Makeself 2.4.2\n\
label=\"Demo Installer\"\n\
script=\"./setup\"\n\
targetdir=\"makeself-1-2\"\n\
decrypt_cmd=\"\"\n\
skip=\"8\"\n\
exit 0\n";

/// A gzip tar holding the `(name, body)` members.
fn tar_gz(members: &[(&str, &[u8])]) -> Vec<u8> {
    let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut tar = tar::Builder::new(gz);
    for (name, body) in members {
        let mut header = tar::Header::new_ustar();
        header.set_size(body.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        tar.append_data(&mut header, name, *body).unwrap();
    }
    tar.into_inner().unwrap().finish().unwrap()
}

fn analyzed_paths(bytes: &[u8], name: &str) -> Vec<(String, String)> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(name);
    std::fs::File::create(&path)
        .unwrap()
        .write_all(bytes)
        .unwrap();
    let options = cleave::AnalysisOptions {
        yara: false,
        ..Default::default()
    };
    let mut report = cleave::analyze_file(&path, &options).expect("analyze");
    report.finalize();
    report
        .files
        .iter()
        .map(|f| (f.path.clone(), f.file_type.clone()))
        .collect()
}

#[test]
fn makeself_members_are_analyzed_as_leaves() {
    let setup = b"#!/bin/sh\ncp ./payload /usr/local/bin/payload\n";
    let mut file = MAKESELF_HEADER.as_bytes().to_vec();
    file.extend(tar_gz(&[("./setup", setup.as_slice())]));
    let paths = analyzed_paths(&file, "demo.run");
    assert!(
        paths
            .iter()
            .any(|(path, kind)| path.ends_with("demo.run!!setup") && kind == "shell"),
        "setup member missing: {paths:?}"
    );
}

#[test]
fn script_without_payload_has_no_members() {
    let mut file = b"#!/bin/sh\necho start\n".to_vec();
    // A gzip magic and header on a line of its own, followed by more script.
    file.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03, b'\n']);
    file.extend_from_slice(b"echo done\n");
    let paths = analyzed_paths(&file, "plain.sh");
    assert!(
        paths.iter().all(|(path, _)| !path.contains("!!")),
        "unexpected members: {paths:?}"
    );
}

#[test]
fn makeself_specimen_unpacks_miner_and_installer() {
    let Some((_dir, sample)) = crate::support::sample_file("script/grip") else {
        return;
    };
    let options = cleave::AnalysisOptions {
        yara: false,
        ..Default::default()
    };
    let mut report = cleave::analyze_file(&sample, &options).expect("analyze");
    report.finalize();
    for member in ["grip!!s", "grip!!eyelog"] {
        assert!(
            report
                .files
                .iter()
                .any(|f| f.path.ends_with(member) && f.file_type == "elf"),
            "{member} not analyzed as an ELF leaf"
        );
    }
}
