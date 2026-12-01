# Test samples

This repository holds no malware. Tests that need real malicious files read
them from the hostile corpus, a separate checkout at `../hostile-corpus`
(override with `HOSTILE_CORPUS=/path/to/hostile-corpus`). cleave's samples live
under its `cleave/` directory, grouped by file format, and a test names a
sample by its path there: `macho/gapi-update.macho` is read from
`$HOSTILE_CORPUS/cleave/macho/gapi-update.macho_xor_0x42_encoded`.

Without the corpus those tests print a `SKIP:` line and pass. Set
`CLEAVE_TEST_REQUIRE_FIXTURES=1` to make a missing sample fail instead.

Samples are stored XOR-encoded with the key `0x42` and named with a
`_xor_0x42_encoded` suffix, so no checkout holds a live sample that endpoint
protection would quarantine or that someone could run by accident. Tests decode
them in memory (`crate::test_samples::read` in unit tests, `support::sample`
and `support::sample_file` in `tests/it`). A sample's provenance note
(`NAME.md`) sits beside it in the corpus.

To add a sample, encode it into the corpus (XOR is its own inverse, so the
same command decodes):

```sh
python3 -c 'import sys; d=open(sys.argv[1],"rb").read(); open(sys.argv[2],"wb").write(bytes(b^0x42 for b in d))' IN OUT
```

`tests/it/sample_encoding_test.rs` fails if an encoded sample appears in this
repository or a raw file appears in the corpus.
