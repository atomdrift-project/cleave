use super::*;

/// An Outlook attachment is analyzed as a nested member named after its
/// filename, typed from its bytes plus that name, and an attached
/// message recurses one level down.
#[test]
fn msg_attachments_attach_as_named_members() {
    use ole2::tests::{build_cfb, utf16};
    let a0 = "/__attach_version1.0_#00000000";
    let a1 = "/__attach_version1.0_#00000001";
    let inner = format!("{a1}/__substg1.0_3701000D");
    let msg = build_cfb(&[
        ("/__substg1.0_0037001F", &utf16("subject")),
        (
            &format!("{a0}/__substg1.0_37010102"),
            b"<html><body><script>document.write('x')</script></body></html>",
        ),
        (&format!("{a0}/__substg1.0_3707001F"), &utf16("lure.html")),
        (&format!("{a1}/__substg1.0_3001001F"), &utf16("Fwd")),
        (&format!("{inner}/__substg1.0_0037001F"), &utf16("inner")),
        (
            &format!("{inner}/__attach_version1.0_#00000000/__substg1.0_37010102"),
            b"#!/bin/sh\necho hi\n",
        ),
        (
            &format!("{inner}/__attach_version1.0_#00000000/__substg1.0_3707001F"),
            &utf16("run.sh"),
        ),
    ]);

    let report = OfficeAnalyzer::new().analyze_office(
        Path::new("/samples/mail.msg"),
        &msg,
        &FileType::OleDoc,
        0,
        None,
        None,
        None,
        None,
    );
    assert_eq!(report.target.file_type, "msg");
    let files: Vec<(&str, &str, u32)> = report
        .files
        .iter()
        .map(|f| (f.path.as_str(), f.file_type.as_str(), f.depth))
        .collect();
    assert!(
        files.contains(&("mail.msg!!lure.html", "html", 1)),
        "html attachment missing: {files:?}"
    );
    assert!(
        files.contains(&("mail.msg!!Fwd.msg", "msg", 1)),
        "attached message missing: {files:?}"
    );
    assert!(
        files.contains(&("mail.msg!!Fwd.msg!!run.sh", "shell", 2)),
        "attached message's attachment missing: {files:?}"
    );
}

/// An executable an OLE1 Packager object wraps is carved at the offset
/// filefacts reports and analyzed as a member of the document.
#[test]
fn packaged_executables_are_analyzed_as_members() {
    use ole2::tests::build_cfb;
    let mut pe = vec![0u8; 2048];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3C] = 0x80;
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    let mut body = 2_u16.to_le_bytes().to_vec();
    for s in ["payload.exe", "C:\\Users\\Public\\payload.exe"] {
        body.extend_from_slice(s.as_bytes());
        body.push(0);
    }
    body.extend_from_slice(&[0, 0, 3, 0]);
    let temp = b"C:\\Temp\\payload.exe\0";
    body.extend_from_slice(&(temp.len() as u32).to_le_bytes());
    body.extend_from_slice(temp);
    body.extend_from_slice(&(pe.len() as u32).to_le_bytes());
    body.extend_from_slice(&pe);
    let mut native = (body.len() as u32).to_le_bytes().to_vec();
    native.extend_from_slice(&body);
    let doc = build_cfb(&[
        ("/WordDocument", &[0xEC, 0xA5, 0xC1, 0x00]),
        ("/ObjectPool/_1000/\u{1}Ole10Native", &native),
    ]);

    let report = OfficeAnalyzer::new().analyze_office(
        Path::new("/samples/invoice.doc"),
        &doc,
        &FileType::OleDoc,
        0,
        None,
        None,
        None,
        None,
    );
    assert_eq!(report.target.file_type, "doc");
    let files: Vec<(&str, &str)> = report
        .files
        .iter()
        .map(|f| (f.path.as_str(), f.file_type.as_str()))
        .collect();
    assert!(
        files.contains(&("invoice.doc!!ole/ObjectPool__1000_payload.exe", "pe")),
        "packaged payload missing: {files:?}"
    );
}

/// A deflated `word/document.xml`'s body text reaches `report.strings`
/// through filefacts' document-text literals.
#[test]
fn deflated_docx_body_text_reaches_report_strings() {
    use std::io::Write;
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut w = zip::ZipWriter::new(&mut buf);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        w.start_file("[Content_Types].xml", opts)
            .expect("start content types");
        w.write_all(
            br#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#,
        )
        .expect("write content types");
        w.start_file("word/document.xml", opts)
            .expect("start document");
        w.write_all(
            br#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>You have won the lottery</w:t></w:r></w:p></w:body></w:document>"#,
        )
        .expect("write document");
        w.finish().expect("finish zip");
    }
    let report = OfficeAnalyzer::new().analyze_office(
        Path::new("/samples/lure.docx"),
        &buf.into_inner(),
        &FileType::Ooxml,
        0,
        None,
        None,
        None,
        None,
    );
    assert!(
        report
            .strings
            .iter()
            .any(|s| s.value.contains("You have won the lottery")),
        "{:?}",
        report.strings
    );
}
