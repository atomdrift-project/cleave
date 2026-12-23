//! Which of a file's extracted strings equal a given value.
//!
//! A large binary carries hundreds of thousands of strings and a rule set asks
//! about a few dozen values, so the index holds one keyed hash per string and
//! none of the strings: one allocation and one sort per file. A lookup names
//! the strings whose hash agrees and the caller compares their values, so a
//! collision costs a comparison and never a wrong answer. The key is drawn per
//! index, so a file cannot be written to make its strings collide.

use std::hash::{BuildHasher, RandomState};

/// The strings of one file by the hash of a key derived from each value.
#[derive(Debug)]
pub(crate) struct ExactIndex {
    keys: RandomState,
    /// `(hash of the key, index of the string)`, sorted: the strings of one
    /// key are neighbours, in the order the file holds them.
    entries: Vec<(u64, u32)>,
}

impl ExactIndex {
    /// Index `values` by the bytes `key` derives from each. `key` receives a
    /// buffer to write a derived key into, and returns the key.
    pub(super) fn build<'v>(
        values: impl Iterator<Item = &'v str>,
        key: impl for<'b> Fn(&'b str, &'b mut Vec<u8>) -> &'b [u8],
    ) -> Self {
        let keys = RandomState::new();
        let mut buffer = Vec::new();
        let mut entries: Vec<(u64, u32)> = values
            .zip(0u32..)
            .map(|(value, index)| (keys.hash_one(key(value, &mut buffer)), index))
            .collect();
        entries.sort_unstable();
        Self { keys, entries }
    }

    /// Indices, ascending, of the strings whose key may be `key`: every string
    /// with that key, and any other whose hash collides with it.
    pub(super) fn candidates(&self, key: &[u8]) -> impl Iterator<Item = u32> + '_ {
        let hash = self.keys.hash_one(key);
        let start = self.entries.partition_point(|&(other, _)| other < hash);
        self.entries
            .get(start..)
            .unwrap_or_default()
            .iter()
            .take_while(move |&&(other, _)| other == hash)
            .map(|&(_, index)| index)
    }
}

/// The key of a case-insensitive lookup: `value` lowercased as
/// [`str::to_lowercase`] lowercases it, without an allocation for ASCII.
pub(super) fn lowercased<'b>(value: &'b str, buffer: &'b mut Vec<u8>) -> &'b [u8] {
    buffer.clear();
    if value.is_ascii() {
        buffer.extend(value.bytes().map(|byte| byte.to_ascii_lowercase()));
    } else {
        buffer.extend_from_slice(value.to_lowercase().as_bytes());
    }
    buffer
}

#[cfg(test)]
mod tests {
    use super::{ExactIndex, lowercased};

    const VALUES: [&str; 7] = ["/bin/sh", "POST", "/bin/sh", "post", "ΟΔΟΣ", "οδος", ""];

    fn equal_to(index: &ExactIndex, wanted: &str) -> Vec<u32> {
        index
            .candidates(wanted.as_bytes())
            .filter(|&at| VALUES.get(at as usize) == Some(&wanted))
            .collect()
    }

    #[test]
    fn a_value_names_every_string_equal_to_it_in_file_order() {
        let index = ExactIndex::build(VALUES.into_iter(), |value, _| value.as_bytes());
        assert_eq!(equal_to(&index, "/bin/sh"), [0, 2]);
        assert_eq!(equal_to(&index, "post"), [3]);
        assert_eq!(equal_to(&index, ""), [6]);
        assert_eq!(equal_to(&index, "absent"), [] as [u32; 0]);
    }

    /// The case-insensitive key is the string `to_lowercase` gives, final
    /// sigma included, so the index agrees with a map keyed on that string.
    #[test]
    fn a_lowercased_key_names_the_strings_that_lowercase_to_it() {
        let index = ExactIndex::build(VALUES.into_iter(), lowercased);
        for wanted in VALUES {
            let lowered = wanted.to_lowercase();
            let found: Vec<u32> = index
                .candidates(lowered.as_bytes())
                .filter(|&at| {
                    VALUES
                        .get(at as usize)
                        .is_some_and(|v| v.to_lowercase() == lowered)
                })
                .collect();
            let expected: Vec<u32> = (0u32..)
                .zip(VALUES)
                .filter(|(_, value)| value.to_lowercase() == lowered)
                .map(|(at, _)| at)
                .collect();
            assert_eq!(found, expected, "{wanted:?}");
        }
        assert_eq!(index.candidates(b"post").count(), 2);
    }
}
