//! [`JoinedTexts`] names exactly the texts a per-text search would find.

use super::JoinedTexts;

fn texts(count: usize) -> Vec<String> {
    (0..count).map(|i| format!("runtime.fn{i}")).collect()
}

fn joined(texts: &[String]) -> Option<JoinedTexts> {
    JoinedTexts::of(texts.iter().map(String::as_str))
}

#[test]
fn too_few_texts_are_not_joined() {
    assert!(joined(&texts(JoinedTexts::MIN_TEXTS - 1)).is_none());
    assert!(joined(&texts(JoinedTexts::MIN_TEXTS)).is_some());
}

#[test]
fn holding_agrees_with_asking_each_text() -> anyhow::Result<()> {
    let mut all = texts(2000);
    // Several hits in one text, a text that is the needle, an empty text,
    // and a needle spelled across two neighbours.
    all[7] = "aes.aes.aes".to_string();
    all[8] = "aes".to_string();
    all[9] = String::new();
    all[10] = "ends-with-cro".to_string();
    all[11] = "ss-boundary".to_string();
    all[1999] = "last.aes".to_string();
    let joined = joined(&all).ok_or_else(|| anyhow::anyhow!("not joined"))?;
    assert_eq!(joined.len(), all.len());
    for needle in [
        "aes",
        "fn1",
        "runtime.fn1999",
        "cross",
        "last.aes",
        "absent",
        "é",
    ] {
        let expected: Vec<u32> = (0u32..)
            .zip(&all)
            .filter(|(_, text)| text.contains(needle))
            .map(|(i, _)| i)
            .collect();
        assert_eq!(
            joined.holding(needle.as_bytes()),
            Some(expected),
            "{needle}"
        );
    }
    Ok(())
}

#[test]
fn a_needle_that_names_no_text_is_refused() -> anyhow::Result<()> {
    let joined = joined(&texts(2000)).ok_or_else(|| anyhow::anyhow!("not joined"))?;
    // Every text holds the empty needle, and no text holds the terminator:
    // the caller walks them all, as it did before.
    assert_eq!(joined.holding(b""), None);
    assert_eq!(joined.holding(&[b'n', 0xFF, b'r']), None);
    Ok(())
}
