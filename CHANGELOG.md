# Changelog

All notable changes to cleave. Versions follow [semantic versioning](https://semver.org/spec/v2.0.0.html).

## 3.9.1 (2027-01-01)

### Features

- Code embedded in YAML is now analyzed as code: ConfigMaps, Tekton steps, inline Lambdas, and Nuclei templates included.
- LZMA-compressed tarballs are recognized as tarballs by content, whatever the file is called.

### Fixes

- Tarballs split into several gzip, bzip2, or xz streams are read to the end, not abandoned after the first.
- An `unless:` match in one bundled file no longer excuses another, except where the rule's scope joins them.
- APKs stuffed with encrypted filler, invented compression methods, or padded manifests are now read the way Android reads them.
- WiX installers now give up the cabinets holding their payload, not just the one holding their own interface.
- A ZIP that uses one name for both a file and a directory no longer ends extraction early.
- Rules using `count_min` on list values now count every match; the counter used to quit at one.

## 3.9.0 (2027-01-01)

### Features

- Diff rules can count the hostile and suspicious findings a release gained, through the new `delta.gained` metrics.
- Go binaries now report the text they pass to calls like `exec.Command`, even after garble has been at them.
- 32-bit x86 Go binaries now surrender their inline strings.
- Text XORed with a repeating binary key behind an index mask is now decoded in x86-64 PE and ELF files.
- MSI packages now expose their database tables, storage timestamps, and signer to rules; the signature itself is not verified.
- Library users get the one true Hopper v8 parser as the public `v8_result` module; please stop writing others.

### Fixes

- JARs inside encrypted or nested archives now join their own findings with their members' under `scope: archive` rules.
- Renaming the code section no longer hides a binary's code from rules that look in `.text`.
- PowerShell is recognized under any filename, and `-EncodedCommand` is decoded however it is abbreviated or capitalized.
- Stored v8 results that cite archive members by `sha256` now decode instead of failing.
- The analysis cache now stays under its size cap; eviction used to lose the race, once by a full terabyte.
- Diff rules can combine measurements with findings inside a package, and decoded layers pair up across differing paths.

### Optimizations

- Identical files shipped in both a wheel and an sdist are analyzed once, not twice.
- Large archive members reuse warm thread pools instead of spawning and burying one each.
- Unicode regexes are skipped when a file lacks the bytes they need to match.
- Servers can call `warm_server_file_types` at startup, so the first request does not pay for building indexes.

## 3.8.1 (2026-12-29)

### Security

- Compressed tarballs now refuse decompression bombs mid-stream, and deeply nested JSON caps key indexing instead of burning gigabytes.

### Features

- Library callers can diff stored Hopper v8 results via `from_v8_result`, and diffs now flag changed package entry points.
- Shell heredocs that write systemd services, timers, or sockets now get unit analysis.

### Fixes

- Third-party YARA skips plain text, raw data, and generic JSON; first-party rules and manifests still run.

### Optimizations

- Text, CSV, and JSON files over 64 MiB now snapshot head and tail windows while hashing every byte.

## 3.8.0 (2026-12-28)

### Features

- Rules can now judge what a patch or release changed, matching gained or lost traits and `delta.` facts.
- Diff reports now classify version jumps, print diff findings first, and carry byte `spans` on trait changes.
- Pass a second path to `test-rules` to debug diff rules; fixture validation now judges old/new diff pairs too.
- Library users can compare already-scanned artifacts in memory with `diff_reports`, instead of scanning them twice.

### Fixes

- Empty 7z archives with a folder and no packed streams no longer panic during extraction.
- Source-only JARs now take the ordinary ZIP path, and decoded snippets carry source context instead of arriving bare.

### Optimizations

- Differential tarball reads now reuse unchanged members from the baseline and spill large archives to disk.

## 3.7.1 (2026-12-25)

### Security

- A few dozen stray asterisks in C source could stall a scan for billions of steps; it is linear now.

### Features

- Files changed by one patch are judged together, so an attack split between them is seen by `scope: archive` rules.

### Fixes

- Findings on a whole patched file must now rest on added lines; the patch was blamed for the original's code.
- Archives on busy shared hosts were analyzed one member at a time; a 76 second scan now takes 5.5.

### Optimizations

- Threads on large Linux hosts wait far less for the allocator; an 11 GB scan took 180 seconds, not 215.

## 3.7.0 (2026-12-24)

### Features

- Patches are taken apart: each file a diff changes is analyzed in its own language, by the ordinary rules.
- When the original is in the archive or beside the patch, the whole patched file is analyzed, not a fragment.
- Debian patch series are applied in order to the upstream tarball, and patches in source RPMs to theirs.
- Findings on a patch fragment must rest on added lines; old code is not the patch author's doing.
- Diffs with no file extension, as is usual in `debian/patches`, are now recognized by their content.
- Programs with their headers cut off or wiped are now recognized as x86 code, not opaque data.
- JavaScript data flow now follows functions bound to a `const`, and functions invoked where they are written.
- Library users can call `in_flight` to learn which file a stuck scan is on, and at which stage.

### Fixes

- Small files no longer stall for seconds behind the members of a large archive in the same scan.
- Long Linux scans no longer pile up hundreds of thousands of memory mappings, creeping toward the kernel's limit.
- The `member_types` observer is now told about top-level files, not only archive members.

### Optimizations

- Archives are read while earlier members are still being analyzed, instead of stopping for the slowest one.
- Compressed Apple disk images are decoded on all cores, instead of leaving 7-Zip to do it on one.
- The xz decoder is now liblzma 5.8, twice as fast as the old one.
- Executables embedded in ELF files, and PyInstaller archives, are analyzed while the host is still being parsed.
- Long character-run patterns are matched without an automaton; one took 1.8 seconds on a single script.
- Rules search all function names and strings of a large binary at once, not one by one.
- Source that the grammar cannot read is abandoned early, instead of after many seconds of trying.
- Large scripts in an archive now share a memory budget, which lowers peak usage; tune it with `CLEAVE_SOURCE_WORKING_SET_MB`.
- Long-lived library users can call `release_rule_sources` to free about 150 MB of rule text after loading.

## 3.6.0 (2026-12-23)

### Features

- Breaking: rules that state no `conf` now get 0.7, not 1.0; certainty must be claimed, not assumed.
- Breaking: YARA rules that loop over bytes to decode them are no longer run; use `type: encoded`.
- Breaking: third-party YARA rules that hash whole files, sections or resources are dropped, as they read far too much.
- Rules can find text hidden under an unknown repeating XOR key, up to 16 bytes long, with `key:`.
- Single-byte XOR no longer hides embedded ELF and Mach-O binaries, plists, systemd units, scheduled tasks or scripts.
- Strings behind rolling, indexed and seeded XOR routines in Windows and Linux binaries are now decoded.
- Programs that shell scripts feed to interpreters through pipes, here-strings, `sudo` or saved heredocs are now analyzed.
- Base 36 and 62 Packer JavaScript, and pages written through rotating alphabets, are now unpacked.
- Base64 text XORed with one byte, and NSIS `System::Call` loader calls in data files, are now decoded.
- Validation now flags hostile rules that claim `conf: 1.0` on a single kind of evidence.

### Fixes

- The `test-rules` command said matching YARA rules did not match, because it scanned without them.
- Up to 32 programs embedded in a shell script are analyzed, not 8, so decoys cannot hide the payload.
- Functions in Go ELF binaries linked with C code are now listed at their real addresses.
- Compiled rules left by an older version are no longer reused after an upgrade that changes how rules compile.
- Composite rules with a confidence outside 0 to 1 are now reported, instead of quietly accepted.

### Optimizations

- Raw content is swept for rule patterns by one automaton, instead of reading every file six times.
- Strings, structure and functions of large ELF binaries are read in parallel, not one after another.
- Go ELF functions are taken from the binary's own table, instead of being rediscovered by disassembly.
- Large ZIP members are inflated and hashed ahead, while the previous one is still being read.
- An archive's own YARA scan now runs beside the analysis of its members, not after it.
- Files are read and unpacked while the rules are still loading, instead of waiting for them.
- Data-flow call rules look calls up by name, instead of walking every call in the file.
- Syntax queries are no longer batched, as that cost more than it saved; `CLEAVE_AST_BATCH=1` restores it.
- Library users can pass a file already read to `analyze_file_read`, so it is hashed once, not twice.

## 3.5.0 (2026-12-22)

### Features

- Base64, hex and Base85 blobs hidden in SVG and JSON files are now exposed to rules under `encoded.*` facts.

### Fixes

- UTF-16 source files are now reported under their real SHA-256 and size, not those of the converted text.
- Multi-line UTF-16 strings in Windows and .NET binaries are no longer dropped as garbage.
- Trace tokens in mail headers and links are no longer reported as encoded payloads, unless they decode to something actionable.
- Base64 mail bodies and sender logos are rated baseline; encoding mail is not a crime, and contents are still analyzed.
- Apple binaries signed under the older 2011 Code Signing CA stay trusted.

## 3.4.1 (2026-12-21)

### Features

- Crontab commands are now carved out as shell, so AST and call rules stop choking on the schedule.
- HTML frame sources, helper-injected scripts, and literal JavaScript `import()` calls are now tracked as references or imports.
- Add `rule_update::disable_downloads` so offline embedders never touch the network, credentials, or sign-in during rule loads.

### Fixes

- Rule recovery errors now name the active tool instead of hardcoding `cleave`.

## 3.4.0 (2026-12-20)

### Security

- A tiny hostile SquashFS image could exhaust memory through `ruzstd` (RUSTSEC-2026-0344); the new decoder enforces limits.

### Features

- Package install hooks that reach a suspicious script, even through imports, are now flagged.
- GitHub Actions steps that run a suspicious script with secrets in the environment are now flagged.
- Near misses of popular Perl modules are caught with the new `top-cpan-modules` typo dataset, colons or dashes.
- Perl values are traced from `%ENV` reads through bindings, interpolation, hashes, file handles and loops.
- Constant arguments at native library calls are recorded, as was already done for direct syscalls.

### Fixes

- Symbol rules giving only `is:` never matched, so typosquatted npm dependencies went unreported; they match now.
- Inline C, HTML::Mason and Template Toolkit code inside Perl is now analyzed as its own language.
- Quoted interpreter code is extracted when other options come first, as in `perl -MIO -we`, or across lines.
- Rules using `query:` over consecutive statements now match when an alternation comes before a literal.
- Nuitka 4 programs are now unpacked, and bundles that fail to unpack are reported as partly analyzed.
- Linux initrds are unpacked past their first archive, so the compressed main initramfs is no longer skipped.
- On Unix, scans deadlocked over duplicate files now recover in about a second, not three minutes.
- Typo checks knew under 100 popular packages each for npm and PyPI; they now know about 1,000.
- Perl string eval, dynamic require, file do and backticks are no longer missed as calls; backticks are named `qx`.
- CPAN distributions with missing or ancient metadata are identified, and `META.json` no longer passes for Python headers.

### Optimizations

- Large pattern indexes are built as compact NFAs, not DFAs that held gigabytes during folder scans.
- The regex scratch pool is halved; raise `CLEAVE_REGEX_SCRATCH_MB` if scans of huge archives slow down.
- On macOS, freed memory is returned after one second, instead of being sat on for ten minutes.
- Comment-ignoring and sibling AST queries run only where they can match, not at every node.
- Calls in minified bundles are looked up by name, instead of walking every call for every rule.
- The heaviest archive members are analyzed first, so one giant no longer finishes alone.
- Copies of one archive under different names now share a single walk of its members.
- PDFs and `package.json` files are parsed once per scan, not twice.
- Archive-heavy folder scans give each archive its own worker lane, so one no longer waits behind another.
- Files over the folder-scan size limit are skipped before waiting for memory, not after.

## 3.3.0 (2026-12-16)

### Features

- Breaking: quoted code and decoded payloads are separate `##` entries with hex offsets, not parent findings.
- Breaking: embedded-language and quoted-source markers are gone; rules naming them must use `parent.type` instead.
- Decode base64, hex, XOR, and arithmetic files or overlays, js-confuser output, and keystream-XORed string tables.
- Analyze inline scripts in Windows `.lnk` arguments and commands passed to Python pickle execution callables.
- Unpack ELF and Mach-O PyInstaller/Nuitka bundles, Makeself installers, AppImages, static libraries, and zlib streams.
- Try passwords on encrypted RAR, read sibling password files, and pass recovered Inno Setup passwords to `innoextract`.
- Extract `chat_template` and system prompts from JSON model configs and safetensors headers without scanning weights.
- Track CI workflow secrets flowing into files and flag exfiltration to known `request-collector-hosts`.
- Text rules now see PDF page text and Office body text, compressed or not.
- Add `--leaves-dir` to save every decoded or carved payload, named by its SHA-256.

### Fixes

- Fix rule-loading deadlocks during automatic updates and when reading YARA sources off a busy analysis pool.
- Non-ASCII text resembling base64 could panic the analyzer; it no longer does.
- Cached reports no longer carry filename findings to the same bytes under another name.
- Stalled installer extractors are killed after a minute, and the report says contents are missing.
- Recover readable members from damaged ZIPs and detect encrypted ZIPs past their tenth entry.
- Always extract GGUF's primary `tokenizer.chat_template` first so dummy named templates cannot evict it.
- Stop placing decoded leaf evidence at host offsets, so `near_bytes` only measures matching byte spaces.
- An archive member's finding no longer satisfies `for:` as though the archive itself matched.
- Stop unescaping backslashes inside raw Python, Go, Rust, shell, and C# literals during `ast` extraction.
- Fall back to source rules when an installed pack only holds compiled rules for another build.

### Optimizations

- Prefilter literal and hex rules in one pass, skipping those whose bytes are absent.
- Skip text rules with absent needles, even those carrying `unless:` or location constraints.
- Automatic rule installs no longer compile every YARA set up front.
- Analyze decoded payloads in memory instead of writing temporary files.
- `validate` analyzes fixtures in memory and puts every thread to work.

## 3.3.0-rc.1 (2026-11-30)

### Security

- Password probes on encrypted ZIP and 7z left empty members revealing which built-in password worked; probes write nothing now.
- A wrong 7z password could decode to nothing without error and be accepted; passwords are now proven by CRC.

### Features

- Add `cleave rules` to update, list, version, pack and unpack rules; update-rules still works.
- Rules install as one packed file per feed; existing installs are repacked once, without the network.
- Updates fetch published `rules.compiled` when this build can load it, and sources otherwise.
- Run JavaScript rules on the source inside compiled JXA scripts, standalone or in archives.
- Scan long GGUF metadata strings, and recover executables base64- or XOR-encoded into them.
- Reports missing content for want of UPX, 7-Zip or innoextract carry a `tool-missing` gap and are never cached.
- `CLEAVE_AST_QUERY_TIMING` logs the slowest tree-sitter queries in each batch.

### Fixes

- Analyze the plaintext members of an encrypted ZIP even when no password opens the rest.
- Unpack Arch packages compressed with xz, gzip, bzip2 or nothing, instead of assuming zstd.
- Cache hits rendered without rules dropped archive member findings that a fresh run kept.
- Throttle on Windows commit headroom, not free RAM; a worker committed 132 GB and aborted.
- Report an oversized dependency manifest as cut off, so padding cannot pass for one naming nothing.

### Optimizations

- One-file runs load only their file type's rules first, cutting warm time by about 30% and memory by half.
- Load rules while the file is read and parsed, rather than before.
- Compile large YARA buckets as parallel shards; a first PE scan drops from 3.5 s to under 1 s.
- Rule updates compile rules and changed YARA buckets immediately, so the next scan does not.
- Read only a GGUF model's header and tail; the weights are hashed in passing, never held.
- Choose regex prefilter atoms by estimated hit rate, which cut candidate files by 72%.
- Serialize and compress large archive reports across threads, trimming half a second from package scans.
- Stop probing `PATH` for extractors, fsyncing the cache, and hashing the Windows executable on every run.
- Drop value-flow data from archive members once their rules have run; it was a third of npm reports.
- Fingerprint installed rules with one hash of the pack instead of a stat of 55,000 files.
- Skip a text rule whose needle no extracted string holds even when it has an `unless:` naming another rule, is a `word:`, or names a `section:`. Each swept every string of every binary; an Xcode tree takes a fifth less CPU.

## 3.2.0 (2026-11-28)

### Security

- Text full of `<--` with no closing `>` stalled the markup masker for hours; it is linear now.

### Features

- Analyze GGUF models: rules read the header, and chat templates and bytes past the tensors are scanned separately.
- Inflate raw headerless deflate streams like any other compressed file instead of ignoring them.
- Pull .NET BinaryFormatter gadgets out of compound files, raw or base64, even when sectors split them.
- `--feed` now defaults to auto, using the best feed your plan opens; sign in with cleave login.
- Rename the feed variable to `CLEAVE_FEED` and the open feed to oss; the old names are gone.
- Removed `--format=tiny`; it lives in atomscan now, where it belongs.
- Capture a script's leading comment block as context, so a benign installer explaining itself is not judged blind.
- Interpret output carries decoded layers, so triage sees what the payload actually was.
- Report the archive member and rule an analysis is stuck on, and stop promptly when cancelled.
- `validate` rejects identical fixtures filed under different severities, which only failed randomly with a warm cache.

### Fixes

- Shell scripts with a shebang and long options are no longer dismissed as CLI help text.
- A cancelled analysis is marked incomplete and never cached, rather than passing for a clean result.

### Optimizations

- Wait briefly on the cache's startup lock, instead of running every thread but one uncached.

## 3.1.0 (2026-11-22)

### Features

- Flag `.pth` startup hooks that import a native extension or sourceless bytecode shipped in the same package.
- Add `validate --dupes` to list atomic traits that consistently match the same bytes.
- Reject `not:` exceptions that can never apply, or that together exclude every match.
- Reject `is:` validators on fixed-text matchers and on regexes with more than one capture group.
- Let `member:` combine with call: to select a field read from that call's result.

### Fixes

- Stop deadlocking on archives that nest an xz tarball on every pool worker.
- Unpack FreeBSD packages whose members are rooted at `/` instead of rejecting them as traversal.
- Decode every member of a concatenated gzip stream, not just the first.
- Unpack cabinets hidden behind a fake PNG prefix, which filefacts now recognizes.
- Treat base64-encoded RAR and 7z payloads as archives, as ZIP already was.
- Route xlsx and other Office variants to the OOXML YARA rules instead of the untyped scan.
- Count a unicode-escape regex match only when it overlaps a decoded escape, not verbatim text.
- Stop placing evidence without source bytes on line 1 when judging nearness.

### Optimizations

- Decode xz and bzip2 tarballs ahead of analysis, cutting large toolchain scans by about a tenth.
- Start an archive's largest native members first, so one big binary no longer runs alone at the end.
- Run YARA beside the parse for large native archive members, as lone binaries already did.
- Skip regexes that cannot match a newline when every line is shorter than their shortest match.
- Cache tree-sitter query analysis, so warm runs skip most of the cost of compiling queries.
- Measure cache table size every few megabytes stored, not every eviction, saving ~37 core-seconds per cold scan.
- Halve `validate` memory and wall time by dropping reports early and starting the largest fixture first.

## 3.0.0 (2026-11-17)

### Security

- Tars with blank size fields hid every member from analysis while npm installed them happily; now repaired and scanned.

### Features

- Breaking: output now defaults to the index view; ask for annotate if you want the old one.
- The scan memory budget can now be set with `CLEAVE_MEMGATE_BUDGET_MB`.

### Fixes

- Archive findings stayed at full severity after every member was downgraded; the rollup now follows its members.
- Cache keys now cover missing extractors and member options, so reports from a different host are not reused.
- Refreshing one traits tree no longer throws away the cache of every other tree.
- Windows path regexes were mistaken for Unicode escapes, transcoding every binary to text; they now scan raw bytes.

### Optimizations

- Mapper cache validation is faster, which shortens startup on every warm run.

## 3.0.0-beta.3 (2026-11-13)

### Features

- installshield ISSetupStream is now unpacked natively, with no external tool.
- the nsis install script is decoded from the header, since 7-zip throws it away.

### Fixes

- msi cabinets were capped at 50 MB, but the 3cx trojan hid in 95 MB; now 2 GiB.
- container composites ran only for mime mail and ignored every other container; fixed.
- payloads carved from nested members lost their parent path, so findings never reached the outer container.
- a script-only path rule could match the ELF a script was carved from, which is the wrong subject.
- an unsigned installer stub was blamed on its payload, but the stub is the unsigned one.

## 3.0.0-beta.2 (2026-11-09)

### Security

- Never install compiled YARA rules from rule bundles; they are native code, so cleave compiles them locally.

### Features

- Recover PyArmor-protected Python and PS2EXE-wrapped PowerShell statically, without running either runtime.
- Recognize Nuitka-compiled binaries and their bundled payloads.
- Recover PE payloads hidden in RC4 table envelopes, metamorphic RC4 grafts and batch certutil hex blobs.
- Analyze Ren'Py RPA archives, rpyc scripts and JPHP bytecode.
- Deobfuscate JavaScript permutations, decimal-packed strings and string tables, including inline scripts in HTML.
- Analyze source package archives as archives, so member rules apply to them.
- Treat a dependency held by its registry for security reasons as hostile on its own.
- Add an experimental render command that redisplays a saved report without rescanning.
- Add an index output format, one row per finding, selected with `--index`.
- Add `exclude_comments` to `type: text`, so a rule can skip source comments in every language filefacts parses.
- Breaking: replace rizin and radare2 with in-process binform analysis; the radare2 component is gone.
- Breaking: bump the JSON schema to 9, and emit `--format json` as one object per line.
- Breaking: retire the tiny output format; terminal and jsonl remain as aliases.
- Breaking: remove `--platforms`, the maximum-criticality filters, and the file size and memory limits.
- Breaking: remove the log-file, update-check, enable-all and full-facts flags, and update's check and pin options.

### Fixes

- Evaluate text rules on source files under 100 bytes: a comment-only file or a short decoded command layer was skipped by every rule without a trait reference.
- Stop reading prose that mentions a command ("or chmod +x the file") as embedded shell code.
- Mask comments for every matcher of a comment-excluding text rule; Unicode patterns read the unmasked text.
- Restore YARA bindings on cached rules, so inline traits and YARA composite legs keep matching after warm-up.
- Drop the fully compiled DFA, which made regex-automata miss byte-mode matches in text and raw rules.
- Keep every member of an explicit union alive in `any` composites instead of dropping alternatives.

### Optimizations

- Recompile only YARA rule sets whose sources changed, instead of starting cold after every update.
- Gate symbol and path regexes behind literal atoms, and batch text candidates and AST queries.
- Run rooted tree-sitter queries per root node on deep trees, and skip comments when rules ignore them.
- Write the analysis cache from its own thread, keeping SQLite waits off scanner workers.
- Size work by macOS super cores, and count ZFS ARC as reclaimable memory.

## 3.0.0-beta.1 (2026-10-13)

### Security Notice

- Removed vulnerable & obsolete `--extract-dir` flag to close a path traversal flaw: [GHSA-rjq9-6g6p-98qr](https://github.com/atomdrift-project/cleave/security/advisories/GHSA-rjq9-6g6p-98qr). Kudos to @ajayk for discovery!

### Features

- Expanded capability validation to cover taxonomy, scope, patterns, and oversized rules.
- Added AST timing diagnostics for validation.
- Removed obsolete server mode as part of the 3.0 beta CLI-only transition.
- Updated RAR extraction to maintained unrar-ng.

### Fixes

- Standardized YARA evaluation across analyzers, archives, and unpacked UPX files so findings and inline traits propagate consistently.
- Hardened archive, LZX, and PyInstaller parsing against malformed or oversized untrusted inputs.
- Sanitized terminal output to escape control sequences and Unicode directionality controls.

### Optimizations

- Accelerated rule validation with caching, AST reuse, parallel checks, regex batching, and metadata caching.

## 2.12.1 (2026-10-10)

### Fixes

- Replace UnRAR `extract_to` with in-memory or private-dir extraction, blocking hostile hardlinks.
- Count decoded RAR bytes against the extraction budget, not header-declared sizes.
- Reject `..` and absolute member names during sample extraction.
- Run extractors with an allowlisted environment, so API tokens never reach them.
- Invoke 7z, nm, lldb and gdb by absolute path, with `--` before file arguments.
- Create UPX temp copies owner-only, without inheriting setuid or world-writable bits.
- Return 403 for missing paths in `/analyze-path`, closing a file-existence probe.
- Fail truncated uploads, and honor the configured 250 MB limit instead of axum's 2 MB.
- Rate-limit IPv6 clients per /64 to stop address-rotation bypass.
- Require HTTPS for rule-bundle downloads, and suppress update URLs containing control characters.
- Treat Java library packages as benign only at the class-path root.
- Override the type of `.env`, `.PKGINFO` and `*.rsc` files to Text only when content isn't binary.
- Pin the Electron fixture exemption to its exact SHA-256.
- Truncate regex literal prefixes at whole UTF-8 characters, fixing missed matches.
- Evaluate metrics-based traits in the follow phase for files without source bytes.

### Features

- Add `module_level` and `receiver.from` to `kind: call` symbol conditions.
- Add comments, flow, identity and archive-members views to `cleave facts`/`inspect`.
- Add `graft_located_reference_outcome_traits` to re-check composites using fetch-edge spans.

### Optimizations

- Skip tree-sitter queries whose required literals are absent from the file.
- Cut the AST query CPU budget from 30s to 5s, 3–4× faster on large extensions.

## 2.12.0 (2026-10-09)

### Upgrade Notes

- `for: archive` is retired; target `zip`, `tar`, `rar`, `7z` or `cpio` explicitly.
- Alpine `.apk` files now match `alpine_apk`, not `apk`.
- `cleave validate` rejects filename-based convictions and about 93 retired IDs.

### Features

- New formats: RAR, 7z, cpio, Snap/SquashFS, PHAR, NIB/XIB and AppleScript, plus improved XAR.
- New file types: YARA, JSP, ASP, CFML, TeX, PostScript, DOS COM, mIRC/ircII and raw shellcode.
- New decoders: repeating-key XOR in PE files, Mach-O ChaCha payloads, PowerShell literals and obfuscated Lua.
- Scripts embedded in GitHub Actions workflows are analyzed as code.
- Chrome extension manifests report declared permissions and host access.
- Reports name compression and encoding layers, and flag analysis gaps such as incomplete disassembly.
- `tiny` and `interpret` output show the evidence behind each composite verdict.
- Rules gain YARA-style hex syntax, `not:` and `is:` conditions, and new composite scopes.

### Fixes

- Composites without `scope:` no longer combine evidence across archive members, ending false hostile verdicts.
- Fewer false positives: tar `./` entries are no longer flagged as zip-slip, YARA rule files and signature catalogs no longer match their own rules, and chart-linked OOXML workbooks are no longer flagged as template injection. VBA presence is now notable, not suspicious.
- Archive nesting depth rose from 10 to 32.
- Fixed UTF-16 decoding, including text without a BOM.
- Results from incomplete analyses are no longer cached.

### Optimizations

- Scanning and `cleave validate` are faster, and the work spent on pathological payloads is capped.

## 2.11.0 (2026-09-14)

### Features

- Font analyzer (sfnt/WOFF/WOFF2/EOT) and media analyzer (WAV, AIFF, MP3, MP4, ICO, GIF, BMP, WebP).
- SVG is its own rule type.
- `is: base64` string validator.
- Symbol conditions gained argument positions (`index:`) and value provenance (`from:` with transfer models).
- `downgrade:` gained `scope:` (defaults to file) so one archive member can't silence a rule in another.
- New `analysis_gaps` field reports incomplete analysis in text and JSON, independently of findings.
- `cleave validate` fixtures assert required/forbidden trait hierarchies and required analysis gaps.
- Nine new validators, and hostile composites now need two notable+ legs instead of one.
- Unparseable trait files warn on every run, not just the run that rebuilt the cache.
- PE version-info extraction now enumerates the StringTable structurally, surfacing custom vendor keys like `CompiledScript`.
- PE FileDescription projects to identity title when filefacts supplies none.

### Fixes

- Cache stores key on the traits revision the analysis ran under.
- Archive/decoded roots are never rebuilt from the leaf cache, which dropped children.
- Findings demoted by their own `downgrade:` are kept instead of stripped away entirely.
- Call symbols come from filefacts, giving chained calls one matchable spelling (`open.read`).
- C functions are named by identifier, not by their whole signature.
- Proximity evidence keeps per-offset locations and the winning window's real matched text.
- MSI/OLE/OOXML and Java class reports populate strings, so `type: text` rules work.
- `section: any` is honored by the matcher and spans all mapped sections.
- JAR class triage ranks classes by constant-pool salience rather than attacker-controlled archive order.
- Embedded-binary scanning dedupes by content and samples across the file.
- Mach-O ad-hoc signing no longer double-reports.
- Hex patterns under the concrete-byte floor warn instead of silently never matching.
- Decoded-layer folding rewrites parent IDs, `src`, and composite source edges instead of orphaning them.
- Source string retention is bounded in aggregate.
- `cleave test-rules` evaluates string conditions with their full parameter set.

### Optimizations

- Match locations are collected only for traits that can reach a proximity constraint.
- JAR salience scoring shares the YARA triage read rather than adding a second archive walk.
- Embedded-binary header checks are bucketed per file region (8,192 checks / 1,024 candidates per scan).
- Java class and other analyzers reuse the caller's filefacts parse instead of reopening it.
- wasmtime/cranelift at `opt-level = 2` and `test = false` on helper bins cut cold-build time.

## 2.10.0 (2026-09-10)

### Features

- Trait rules can match nested encoding chains (`base64+base64`).
- New build file-type group; pbxproj and CMake file types usable in rules.
- New filetypes recognized: YAML, PGP, SquashFS, Snap, Flatpak.

### Fixes

- The rich terminal view trims extraneous context.

## 2.9.0 (2026-09-08)

### Features

- JSON reports now include `supp[]`, the traits that matched but were suppressed or demoted by an `unless:`/`downgrade:` leg.
- Composites now carry `uses[]`, the indices of the components they fired on.
- `conf` is always emitted, no longer omitted at 0.5.
- New `cleave regex-cost` subcommand checks patterns for lazy-DFA explosion.
- New regex-explosion validator rejects rules that blow up on bundle-shaped text.
- Decodes Unicode variation-selector steganography.
- Detects PyPI typosquats at edit distance 1 from high-value package names.
- Flags generator-produced identifiers such as DGA labels, maldoc authors, and bundle IDs.
- Reports how much of a VS Code extension pack the publisher actually owns.
- New `references.security_hold_count` counts dependencies pulled for security holds.

### Fixes

- JAR analysis no longer truncates at 100 non-class members.
- A single huge JAR no longer monopolizes the thread pool.
- Container-scope import checks no longer see zero imports under compact retention.
- UPX timeouts and missing binaries are no longer reported as hostile findings.
- Fixed `traits_version` attribution, Java predicates, directory refs, and the Windows memory guard.

### Optimizations

- Regex pre-warming at startup drops a small Python wheel from ~640 ms to ~100 ms.
- Symbol matching uses cleave's thread-local regex scratch instead of the crate's shared pool.
- Duplicate archive members are analyzed once rather than per occurrence.
- Eager full-DFA construction is off by default, saving ~95 MiB on a 44k-pattern set.
- Archive fan-out backs off under host memory pressure.
- cgroup accounting no longer counts page cache as used, which had reported 15.6 GiB free where 55 GiB was.
- The LLM render draws one window per finding, cutting 11% of repeated evidence.

## 2.8.0 (2026-08-25)

### Features

- Expanded embedded-script analysis, including layered deobfuscation and encoded PowerShell detection.
- Added broader archive, SFX, symbol, AES-payload, and format analysis.
- Expanded capability/composite-rule semantics and validation.

### Bugfixes

- Corrected composite applicability, all conditions, offset attribution, and duplicate string handling.
- Improved YARA/source invalidation and rule-loading correctness.
- Fixed several memory, subprocess, and platform edge cases.

### Optimizations

- Added parallel archive analysis and bounded member rebuilding.
- Added regex windowing, cached searchers, indexed capability evaluation, and memory compaction.
- Added heap profiling and Rayon nesting controls.

## 2.7.2 (2026-08-14)

### Fixes

- Windows binaries are back. An `unused_imports = "deny"` failure on a Unix-only `anyhow::Context` import broke the Windows build.
- YARA rule fingerprint now hashes file contents, not just path + length.
- Trait YAML without an inline `type: yara` rule no longer invalidates compiled YARA.
- Fingerprint combination is order-independent without the collision risk of the old `wrapping_add` sum.

### Performance

- The new content hash is memoized on disk against the existing stat-only traits walk.

### Release engineering

- Release matrix split into fast (native, Windows, cross — ~30 min) and slow (emulated/VM platforms — up to 75 min) waves.
- Publish logic extracted into a reusable publish-assets composite action, shared by both waves.
- Windows ARM64 dropped from the default matrix.
- 32-bit ARM musl targets now link `-lgcc` for the jemalloc intrinsics (`__ffsdi2`, byte-width CAS) that musl and compiler_builtins don't provide.

### Dependencies

- Updated filefacts, stng 1.8.0 → 1.9.0, libredox 0.1.19 → 0.1.20.

## 2.7.1 (2026-08-14)

### Faster

- Pre-compiled YARA rules ship with the binary — no rule compilation on first scan.
- Big-buffer literal scanning is chunked and parallelized; ASCII patterns skip Unicode compilation.
- Composite rule lookups indexed instead of rebuilt three times per call.

### Detects more

- Win32 EXE, Win64 DLL, Mach-O, ELF executable now map to real file types. Those upstream rules never ran before.
- Fixed a panic on multibyte characters in YARA rule comments.

### Better diffs

- Truncation is severity-ordered: a hostile finding in a late file can no longer be crowded out by baseline noise.
- Version-stamped archive roots are paired, so a version bump shows real per-file changes instead of total churn.
- Diff JSON gains `conf` and `file_type`.

### Correctness

- Caches are keyed by detected file type, and cached results no longer come back missing symbols.
- jemalloc build fix for NetBSD, illumos, and Solaris — this was blocking the release.

### Supply-chain integrity

- Compiled rules carry a fingerprint; a mismatch against source is rejected, not silently scanned with.
- Rule updates de-duplicate case-variant files, so a checkout is identical on every filesystem.
- Full CI/release pipeline landed: 20+ platforms, signed and notarized macOS, SHA-pinned actions.

## 2.7.0 (2026-08-14)

### Faster scanning

- Text traits with alternations or case-insensitive literals now go through the Aho-Corasick prefilter instead of running their regex against every file — the prefilter extracts a mandatory literal set from each pattern, and traits matching inside decoded layers (base64, xor) are still fed candidates from those layers so nothing is gated out.
- Identical bytes are analyzed once: concurrent requests for the same SHA256 (both sides of a diff, duplicate archive members) share a single in-flight analysis, with care taken so Rayon workers never block on it.
- Diffs skip members whose SHA is identical on both sides entirely.
- jemalloc keeps freed pages around for 10 minutes instead of returning them immediately, bounding kernel VMA count without growing RSS.

### Better archive analysis

- Nested member paths keep full provenance (`bundle.zip!!setup.exe!!payload.dll`), and child executables inherit the enclosing archive's config — limits, YARA, extraction settings — instead of standalone defaults.
- SFX/self-extracting installers found inside archives are materialized to temp files so external extractors (7z, innoextract) can open them.
- LZMA-alone (`.lzma`) archives are supported, including base64-embedded blobs.
- With `--all-files`, unrecognized members now get the full pipeline (strings, filefacts, capability evaluation) instead of a bare path entry.
- File-count guard raised from 100k to 350k members (Kibana 9.4 ships ~137k).

### Fewer false positives, fewer misses

- npm download-and-execute detection now only fires on install/publish lifecycle scripts — fixes a Kibana FP from a codegen script.
- Unchanged files that are hostile on both sides of a diff stay visible in the output instead of being filtered as "no change".
- New incompatible-regex validator: trait patterns using lookaround or backreferences — which the linear-time engine silently can't compile — are now a hard validation error instead of dead rules.

### New surface

- Repeatable `--zip-password` flag for encrypted archives (appended to the built-in password list).
- Library API `cleave::extract_member()` returns one member's raw bytes (64 MiB cap).
- New PE layout metrics: header size/ratio, directory-vs-section mismatches, and prose-looking section counts.

## 2.6.0 (2026-08-10)

### Detection

- `type: syscall` traits match for the first time — nothing ever populated the syscall list, so every such rule was dead.
- Syscall conditions take an `args:` predicate, so a rule can pin `PROT_EXEC` on `mprotect`.
- OCI/Docker images, Void `.xbps`, and Gentoo `.gpkg.tar` extract and recurse.
- 20 file types stopped routing to unknown — lockfiles, `.SRCINFO`, OpenDocument, bare gz/bz2/xz, `.dmg`, `.asar`.
- `.dmg` needs upstream 7-Zip (`7zz`); p7zip can't read APFS, so contents went unscanned.

### Correctness

- Long Linux scans aborted with "memory allocation failed" that wasn't OOM: jemalloc's `retain:true` split a VMA per free until the kernel mapping count hit `vm.max_map_count`, at 19 GB RSS against a 108 GiB limit.
- `cleave diff` on directories hid `.github/` — the `.git` skip was a prefix match, so CI workflows, `.gitignore`, and `.gitattributes` were invisible.
- A 1.5 GB APFS partition inside a `.dmg` was analyzed as VBScript: three generic markers hundreds of MB apart satisfied the script sniff, which is now capped at 4 KB.
- Syscall evidence anchored every unresolved call site at byte 0 — the ELF magic.
- Benign fixtures with an explicitly raised cap still failed against a hard-coded suspicious ceiling.

### Rule authoring

- New count-min-regex-alternation validator: `count_min` over an alternation counts one branch repeatedly.
- Alternation-decomposition warnings scoped to counted traits; comment matchers exempt from the regex-length check.
- Directories fanning past 150 subdirectories are flagged — a taxonomy level that became a flat list.
- `well-known/` subdirectory whitelists for `dual-use/`, `app/`, `lib/`, `tool/`.

### Performance

- Byte-native regex: one engine per pattern instead of an ASCII/Unicode pair whose Unicode NFAs ran 5–10× larger. `\w`, `.`, `\s`, `\b` are now ASCII-only against non-ASCII content, as in YARA.
- Members over 10 MiB are mapped, not read — one sample held ~1.4 GB of member buffers at once.
- Member traits, strings, and facts are freed at fold time on the disk-walk paths, which never released them (57,857 members on one archive).
- Whole-file UTF-8 view built once per file; a 487 MB disk image was spending ~185 CPU-s re-transcoding it.
- Universal, file-type, and archive-family regex sets scan concurrently.
- Regex scratch pool is a flat 512 MiB, not 1/32 of RAM: on a 57k-member archive, 2 GiB cost 12.8 GB peak / 506 s, 512 MiB cost 11.6 GB / 468 s.

### Platforms

- 32-bit ARM sizes the regex scratch pool to [64 MiB, 512 MiB] rather than the 64-bit [512 MiB, 4 GiB].
- Homebrew tap renamed: `brew install atomdrift-project/tap/cleave`.

## 2.5.0 (2026-08-04)

### Detection

- Support for analyzing ISO images.
- Mach-O code signatures are verified, not just read.
- Truncated archives raise `anti-analysis/malformed/archive-incomplete`.
- Clearer Mach-O entitlement labels.

### Correctness

- Rizin skip was process-global: a member opting out muted rizin for whatever binary another thread was parsing.
- Truncated gzip now analyzes the decoded prefix instead of aborting with no report at all.
- PE signer names with escaped commas were truncated: `O=Postman\, Inc.` surfaced as `Postman\`, including in finding ids.
- `cleave update` no longer wedges on a dangling traits symlink.

### Performance

- Cold start drops ~5s of per-invocation setup: regex derivations memoized to disk.
- Archive scans: string atoms gate regexes, duplicate lazy compiles deduped.
- Member strings are freed after matching — multiple GB on member-heavy archives.

### Platforms

- Initial Windows & NetBSD builds.
- illumos cross-builds.

## 2.4.0 (2026-07-25)

### Faster

- Large-archive scans up to ~8× faster (a 63k-member archive: 2,865s → matches the 337s loose-file baseline).

### Detection

- Java exfil now needs explicit exfil vocabulary.
- IP filter recovers real hosts like 3.147.61.167 that were dropped as version-strings.
- Better CRX signed-but-unverified detection.
- New filetype: static libs (`.a`).

### Correctness

- Dependency findings dedup per-artifact, not per-report.

### Output

- `--format=interpret` renders LLM-friendly ASCII windows with offset gutters (cheaper for local models); terminal view unchanged.

## 2.3.0 (2026-07-11)

### Features

- `length_min`/`length_max` bound regex match length; replaces costly `{4000,}` repetitions.
- KV length bounds now match strings by byte length (previously never matched).
- New regex-memory validator flags patterns that exceed budget or silently never compile.
- Benign fixtures can require a minimum score.
- Compact JSON: parent id (`pid`), trait IDs in descriptions.
- Archive entries report entropy, magic bytes, and extension/type mismatch.
- PyInstaller entries tagged by kind.
- Tiny render: benign files show their strongest traits; binary windows get hex-offset rows.
- FreeBSD/arm64 builds again!
- Automated trait publishing on a timer (unsigned for now).

### Fixes

- `near_*` windows could match on `any:` legs alone while an `all:` leg sat far away; windows now require every `all:` leg. Fixes false positives.
- Java exfil triggers narrowed to explicit exfil terms; upload alone no longer fires.
- Mach-O malformed-header check skips files under 4 KB.
- XOR payload noise in text files suppressed unless it looks like runnable source.

### Optimizations

- Regex engine rebuilt on `regex_automata` with byte-budgeted caches; removes 1.5–4 GB RSS spikes on large binaries. Match semantics unchanged.
- Parallel prefilter and path-trait evaluation for large archives.
- Indexed `unless:` suppression; was a linear scan per finding.
- YARA scanner cache 4 to 64; avoids ~31k scanner rebuilds on a 13k-member archive.

## 2.2.1 (2026-07-07)

- Performance improvements: lazy loading indexes & mappers.

## 2.2.0 (2026-07-06)

### Features

- New filetype recognition so rules can target WASM, Android DEX, CAB, and APK.
- Local reference graphs linking files to their package/provenance origins (new `reference_graph` type).
- Richer package registry lookups, with registry records grafted into analysis output.
- New `crit: exception` composite rules for clearer intent signalling for trait authors.
- Facts now carry metric spans (byte ranges) pinpointing where each measurement's evidence lives.
- Tiny output gains component-level line detail and a top-5 files summary.

### Fixes

- Fixed YARA cold-bucket and init deadlocks; stopped clearing the YARA cache unnecessarily.
- Fixed base64/XOR false positives in SVG files; added XOR source-detection test fixtures.
- Loosened IP-address and metrics validation to reduce false positives.
- Description-length requirements now also apply to composite rules.

### Performance

- Non-blocking cache cleanup.

## 2.1.2 (2026-06-22)

- matcher: fix subtle hex variable gap bug.
- matcher: add initial entropy window metrics.
- deps: pin to rusqlite 0.39.0 for Rust 1.94 compat.
- validate: increase max suppress cap.

## 2.1.1 (2026-06-22)

- Precompiled YARA files — load prebuilt YARA rules (new yara-precompile tool).
- Dynamic YARA tier loading — tiers load on demand instead of all upfront.
- YARA tier preheating — warms the right tiers based on incoming file type for lower latency.
- `validate --soft` flag — skips directory caps and other taxonomy-cleanliness rules.
- Loads of dependency updates.

## 2.1.0 (2026-06-20)

- DMG & `go.mod` support.
- Experimental `--fetch` support.
- Moved more parsing onto filefacts.
- Added `iter-files --newer-than`.
- Added `validate --soft`.
- Tightened trait validation checks.
- Tightened testdata validation.
- Improved archive decompression handling.
- Fixed Alpine APK multi-member parsing.
- Reduced compact JSON size.
- Improved batch file symbol handling.
- Improved Java class handling.
- Improved source symbol matching.
- Improved binary metadata anchoring.
- Improved rizin/filefacts cache maintenance.
- Updated manifest generator behavior.
- Added pre-commit hook support.
- Updated dependencies.

## 2.0.0 (2026-06-14)

Since our last release (1.4.0):

- Engine swap — all parsing moved to the filefacts crate; breaking JSON schema v3 + CLI renames.
- Context-centric output — context as sole evidence surface, grep-style hex, Z85 compact.
- Package + platform coverage — npm/crate/NuGet/APK/ASAR/CRX archives; FortiOS/PanOS/JunOS/Ivanti, RouterOS, JCL; Program Identity.
- Signed trait-bundle updates — R2-backed `.tar.zst` with sha256, pin/check/update, daily check.
- Memory & perf — admission gate, bounded regex cache (fixed ~7.7 GB leak), SIMD matching.
- Correctness — Mach-O offsets, archive XOR/payload recursion, generic JSON, fewer false positives.

Since rc5:

- Context-centric output — new context module (+925) and major output rewrite: context is the sole evidence surface, grep-style hex windows with bold evidence, overlap-dedup by confidence×level.
- New appliance platforms — FortiOS, PanOS, JunOS, Netscaler, Ivanti detection; plus RouterOS (`.rsc`) and JCL (z/OS) rule support.
- Program Identity — publisher/package metadata surfaced; signing info promoted to notable.
- Z85 binary encoding for compact output; improved embedded-binary display, per-trait offsets.
- Binary fixes — corrected Mach-O FAT offsets; tighter tiny-binary context windows.
- Rule eval timeouts extended (90s) for heavily loaded systems.
- Stricter trait-reference validation, perf sweep, dependency updates.

## 2.0.0-rc.5 (2026-06-09)

### Features

- Added R2-backed trait bundle updates with sha256 verification, atomic install, pin/check/update support, and signed manifest publishing.
- Updated to filefacts 0.9.5 and stng 1.6.0 for richer package, PE/CLR, Mach-O, PE import, and string-extraction signals.
- Added archive routing for package ecosystems like gem, npm, crate, conda, egg, NuGet, IPA, VSIX, Android/Alpine APK, and Arch/FreeBSD pkg.
- Archive/outer-scoped composites can now pool findings across archive members, useful for browser extensions and split payload packages.
- JVM bytecode imports now include owner-qualified symbols like `java/lang/Runtime.exec`.
- npm script capability checks moved toward YAML traits for more precise per-hook supply-chain features.

### Performance

- Trait update artifacts now use `.tar.zst` bundles instead of git clones/pulls.
- Manifest generation now compat-tests release versions and HEAD, caches validation, and supports pre-publish integrity checks.
- Archive members now share the same encoded-payload processing path as standalone files instead of duplicating logic.

### Bugfixes

- Fixed archive members missing encoded-payload findings and decoded payload recursion.
- Fixed archive members skipping XOR extraction, which weakened detection inside npm/zips/jars.
- Tiny structured manifests under 100 bytes now still evaluate KV/value traits.
- UTF-16 test matching now normalizes text like production analysis.
- Office external-template findings now distinguish remote injection targets from benign local template paths.
- IP matching no longer lifts false IPv4 hits out of OIDs or long version strings.
- Edge extension update URLs are treated as first-party, avoiding Chrome extension false positives.
- Embedded-code evidence offsets now map back to parent-file line proximity correctly.

## 2.0.0-rc.4 (2026-06-07)

### Update notifications (initial implementation, not yet live)

- Once-a-day update check against a static TOML manifest (no telemetry); disable with `--no-update-check` or `CLEAVE_NO_UPDATE_CHECK`.
- New manifest tooling: manifest-gen (Go, soak-gated beta/stable channels) and update-manifest (bash, one-shot builds with cosign signing).

### Memory & performance

- Memory-aware admission gate: large archives serialize while small files fill the pool, using live available-memory readings so concurrent instances share the host.
- Archive members analyzed in bounded byte-windows instead of all-resident; per-member reports folded and dropped immediately.
- Trait regexes moved to a bounded LRU cache — the old design leaked every compiled engine (~7.7 GB RSS on member-heavy archives).
- `word:`/`substr:` matching via SIMD literal searchers, no regex engine; ASCII raw patterns skip the unicode engine entirely.
- Evidence values capped at storage time; exact match counts computed only when a rule needs them.
- Accurate physical-core detection (SMT siblings excluded, Apple Silicon P-cores, illumos, FreeBSD/arm64 sysctl fix) drives pool sizing.
- Instantaneous RSS readings on FreeBSD/illumos so the memory gate can reopen; optional memprofile feature for phase-tagged heap accounting.

### Matching semantics & correctness

- AST query cache made unbounded with serialized compiles — fixes nondeterministic finding loss during parallel archive analysis.
- UTF-16 scripts normalized to UTF-8 before text matching — a UTF-16 VBS now matches like its UTF-8 twin.
- `not: exact:` is now case-sensitive, so excluding PowerShell doesn't excuse pOwErShElL.
- AST walks bounded by CPU time, not wall clock — starved threads no longer silently drop detections.
- Markdown code blocks treated as documentation, not embedded scripts.
- New trait surface: `type: comment`, `type: path` (basename/dirname scopes), import `alias:` filters, multi-arg `args:` matching, `is: valid_ip`, bare section names (`rsrc`, `__cstring`) for PE/Mach-O.
- Cache-hit reports re-stamp `file.basename`/`file.stem` — no more phantom diffs between identical files.

### Analyzers

- Chrome/WebExtension manifests now emit neutral per-permission and per-host capability traits instead of hardcoded risk scores.
- XML parsing rejects pathologically deep documents (stack-overflow DoS guard).
- VBA identifier metrics (length, entropy, distinct triggers); compact JSON schema bumped to v6 with smaller evidence locations.

### Rule validation

- New checks: `scope: archive` with non-archive `for:`, repeated inline `unless:` exclusions, duplicate detection scoped to matching sections.
- Explicit `for:` type limit relaxed to 8; per-condition-type caps removed; hardware/gpu taxonomy section added.

### API & maintenance

- New `scan_files()` library entry point (explicit path list, shared resources, streaming callback).
- Symbol source field removed from output; deadlock detection now an opt-in feature.
- Dependency updates.

## 2.0.0-rc.3 (2026-05-28)

### Features

- Electron ASAR archive support — `.asar` containers are now parsed in-memory and their members routed through normal file-type detection.

### Fixes

- Correct identification of Clojure, `.whl`, and `.xpi` files.
- Better Chrome extension (CRX) handling.
- Fixed a trait near/scope matching conflict.
- Trait location info now propagates through to results.

### Internal

- Removed the obsolete fileid crate (~3,700 lines) in favor of the built-in detector.
- Dropped the legacy ast compatibility type (now fully tree-sitter) and the `./traits` directory convention.
- Dependency updates.

## 2.0.0-rc.2 (2026-05-26)

### Features

- Generic JSON analysis. New `FileType::Json` routes any non-manifest `.json` through the generic analyzer (via filefacts); directory scans no longer skip them. (b2a9bf9)
- Cross-file kv comparisons in archives. `type: value` conditions gain `eq:` / `ne:` keys for path-vs-path comparisons, with optional `<filename>::` prefix to reach a sibling archive entry. Case-insensitive, whitespace-trimmed, scalar-only. (3400b90)
- Markdown + PkgInfo archive members now analyzed so cross-file matchers can reach their identity facts. (3400b90)
- `traits_repo` prefers a workspace-local `./traits` before the platform data dir / auto-clone. (b065f97)

### Behavior changes

- Regex↔substr duplicate detection decodes pure-literal regexes (e.g. `\.aws/credentials` ↔ `.aws/credentials`) and adds a complementary-surface allowlist (basename↔content, encoded↔content). (b2a9bf9)
- `protocol` added to the banned vague-subcategory list. (00d15a3)
- `UnifiedSourceAnalyzer::new` no longer returns `Result` (was infallible). (e66f247)
- `ArgFilter` visibility tightened from `pub` to `pub(crate)`. (e66f247)

### Fixes

- filefacts `ArchiveMember` interface hardened — members now expose nested compression, ownership, offsets sub-structs; VBA sentinel relocated to `filefacts::VBA_NON_LITERAL_SENTINEL`. (f3856b6)
- Removed leftover local-dev `[patch]` override for filefacts. (214cf0a)

### Build & deps

- Default release profile = thin LTO + `codegen-units = 16` (~3× faster link); fat LTO is opt-in via new `release-lto` profile and `make release-lto`; wolfi/melange packaging switched to it. (b4538b6)
- Edition bumped to Rust 2024, version → 2.0.0-rc.2. (c4a4c10)
- Deps: filefacts advanced four times (→ 74b002f, plus 0.6 → 0.7); stng 1.4 → 1.5 and moved to crates.io; bincode 1.x dropped; dirs deduped to a single 6.0 copy. (6ed7327, 6e24c11, 6c3d0b7, 00d15a3, a20678e, f3856b6, c4a4c10)

### Internal

- New library override hooks — `set_skip_traits_override`, `set_skip_yara_override`, `set_builtin_yara_only_override` (env vars still work as fallback). (c4a4c10)
- `main.rs` no longer sets `CLEAVE_VERBOSE` (Rust 2024 makes `set_var` unsafe; value was unused). (c4a4c10)
- 130-file Rust 2024 sweep is otherwise mechanical (let-chains, rustfmt 2024 import order). (c4a4c10)

## 2.0.0-rc.1 (2026-05-25)

### Engine swap to filefacts

The new filefacts crate (codeberg.org/atomdrift/filefacts) owns every parse cleave used to do directly. Cleave no longer depends on goblin, gimli, png, jpeg-decoder, or any of the 21 tree-sitter grammar crates.

### Breaking — JSON schema v3

`AnalysisReport` reshaped:

- Removed: `binary_properties`, `code_metrics`, `source_code_metrics`, `overlay_metrics`, `metrics`.
- Added: `filefacts` — typed views (values, metrics, sections, imports, exports, functions, errors). Read `filefacts.values.pe.machine` directly.
- Added: `filefacts_metrics: BTreeMap<String, f64>` — the only numeric metric surface.
- Renamed: `kv_tree` → `values_tree`.

### Breaking — CLI

- `cleave kv` → `cleave value`.
- New: `facts` (alias `inspect`), `imports`, `exports`, `functions`.
- Trait matcher `type: kv` → `type: value`.
- Section gained `flags[]`.

### Features

- Cached AST traits reuse filefacts's `tree_sitter::Tree`.
- Subfile pipeline — better OOXML and embedded-payload routing.
- Archive analyzers reworked; Dockerfile support; archive kv/metrics.
- NATS and gRPC under communication taxonomy.

### Docs & packaging

- New: `docs/INTEGRATION.md`, `RUST_API.md`, `SERVER_API.md`, `JSON.md`.
- New: `packaging/wolfi/` (apko/melange/lima + scripts).

### Build & performance

- Release: `lto = "fat"`, `codegen-units = 1`.
- Profiling: `lto = "thin"`, cu = 16 (cuts ~10 min per link in profiling iterations).
- Dev `opt-level = 3` for cleave + regex + serde_yaml + aho-corasick — kills 30 s of trait-init overhead per subprocess test.
- Strings: skip XOR + UTF-16 scan on large ASCII inputs.
- `analyze` takes the report by ownership instead of cloning.

## 1.4.0 (2026-05-13)

Pre-CackalackyCon release.

### Features

- PDF analysis now reports richer structure: objects, ObjStm contents, streams, signatures, forms, actions, embedded files, and more.
- LNK analysis now extracts richer shortcut metadata: relative paths, volume/network info, environment targets, shim/Darwin data, and more.
- Improved illumos/Solaris support (jemalloc, memory reporting).

### Bugfixes

- Diff formula rendering handles absent formulas cleanly.
- Diff header/formula alignment tests no longer trip unwrap/expect lints.
- PDF stream parsing now records malformed length/delimiter/endstream cases.

## 1.3.1 (2026-05-09)

### Features

- Diff now shows behavioral formula changes per file and in single-file headers.
- Malecule formulas now track updated well-known categories: app, game, lib, tool, and malware.

### Performance

- Metrics diffs are quieter: numeric and boolean signals stay in metrics, raw strings/arrays move to kv.
- Updated analysis/runtime deps, including stng 1.3.0, yara-x 1.16, and Wasmtime/Cranelift 43.

### Bugfixes

- Diff headers no longer overlap when formula fingerprints are wider than filenames.
- Formulas are consistent across terminal, JSON, JSONL, library API, and diff output.
- JSON, JSONL, terminal, API, and diff formulas now use the same confidence/criticality filter.
- Low-confidence, baseline, and component findings no longer pollute formulas.
- Metrics diffs no longer duplicate kv-style string and array changes.

## 1.3.0 (2026-05-08)

### Features

- `cleave diff` compares files or directories across traits, metrics, kv, symbols, strings, and sections.
- `cleave kv` now covers binaries, Office, RTF, PDF, images, JAR/class, pyc, pickle, RPM, PDF, and source.
- Added CHM parsing, LZX decode, member analysis, metrics, and kv.
- Added Office metrics for VBA, XLM, DDE, external refs, embedded payloads, and template injection.
- Added binary provenance: PE manifests, signing data, DWARF, Go build info, Mach-O codesign, entitlements, and plist data.
- `cleave validate` now tests hostile, benign, and does-nothing fixtures.
- Added PyInstaller extraction and kv.

### Performance

- Archive analysis now avoids nested rayon deadlocks.
- ZIP, JAR, CHM, and PyInstaller analysis avoid unnecessary `/tmp` extraction.
- macOS defaults rayon to performance cores when possible.
- YARA stores only the match ranges useful for evidence.
- PNG and JPEG skip huge pixel decodes but keep structural signal.

### Bugfixes

- Large source files skip risky tree-sitter AST parsing.
- Non-OLE `.msg` files no longer go through Office parsing.
- Directory output chooses tied traits deterministically.
- Archive and UPX wrappers inherit child findings correctly.
- Diff suppresses low-value churn and handles order-independent kv arrays.
- Multi-line evidence now indents instead of trashing terminal output.
- Package-lock and XHTML detection were cleaned up.

## 1.2.1 (2026-05-01)

### Features

- `cleave validate` now prints the resolved traits directory for easier rule-pack auditing.

### Performance

- Linux memory limits now respect cgroup v2 `memory.high` / `memory.max`, improving behavior in containers and systemd services.
- Updated stng to 1.2.1 and refreshed dependency versions.

### Bugfixes

- Prevented crashes on deeply indented Python by skipping risky tree-sitter AST parsing and emitting a dedicated suspicious parser finding.
- Moved invisible-Unicode detection out of hardcoded findings and into metrics, reducing false positives while preserving signal for rules.
- Improved string evidence to show context around the actual matched substring.
- Reduced noisy unknown XOR/encoded-payload findings unless the decoded preview contains actionable indicators like commands, scripts, or URLs.
- Cleaned up encoded payload evidence formatting.

## 1.2.0 (2026-04-28)

### Features

- New `kv` subcommand for key-value extraction.
- Scanner support for XDG `.desktop`, XML, Makefile, plain text.
- In-memory analysis support.
- Symbol offset tracking.
- New PE metrics: `primary_signer`, `self_versioned_forwarder`.
- Embedded file and archive entry metrics.
- MBC/ATT&CK data in reports.

### Performance

- Parallel rizin + goblin analysis.
- Reworked rayon threading to eliminate deadlocks.
- Skip rizin for Go binaries; scale rizin by file size.
- Pre-compiled traits and in-memory archive caching.
- SHA256 reuse and cache pre-warming.
- Faster string extraction on embedded binaries.
- Disable YARA in validate mode; cap rizin memory; kill rizin on exit.

### Bugfixes

- Stop misdetecting Kotlin as Python (with AST validation).
- Fix YARA deadlock in capability mapper.
- Fix rayon deadlock in archive analyzer.
- Fix rizin stdout blocking.
- Fix crashes on malformed sections via boundary checks.
- Recover from goblin parse failures; cap unbounded ELF note reader.
- Filter unroutable `.0`-octet IPs.
- Fix CRX3 extraction.
- Handle oversized archive filenames.
- Prevent YARA panics with timeouts and error recovery.

## 1.1.0 (2026-04-10)

### Features

- New systemd service unit file type (`systemd`).
- v4 compact JSON schema for `--format json/jsonl`: string tuples, 2dp metrics, deduplicated findings, criticality as unsigned ordinals 0–5.
- ~60 new PE fields: header scalars, Authenticode, timestamps, anomaly booleans.
- ~20 new ELF fields: header, linking metadata, symbol counts, build ID/debuglink.
- ~25 new Mach-O fields: CPU type, load commands, dylib info, build version, code signature.
- New ELF finding-level metadata: interpreter, soname, needed libs, rpath/runpath, build-id, debuglink.
- Archive member limit raised 1K → 100K.
- `reload_capability_mapper` made public for external hot-reload.

### Improvements

- Non-program archive members skipped by default (previously all entries were fully analyzed).
- Streaming archive implementation removed; single unified code path.
- Code-classified strings evaluated first, capped at max(100, len/20) attempts.
- Already-matched traits not re-evaluated.
- In-memory AES payload decryption (eliminates per-extraction disk I/O).
- Detection limits restored: 256 strings, 1KB file-type sniffing, 5MB AA.
- CLI no longer creates 0-byte log files; log path moved to `XDG_STATE_HOME`.
- `string_value`/`string_literal` renamed to `text` in trait YAML (old names still accepted).
- YARA classifier and fileid extracted to their own crates.

### Bugfixes

- `FileType::Unknown` was incorrectly matched against ELF/PE/Mach-O rules.
- ELF syms incorrectly pushed to imports regardless of `SHN_UNDEF`.
- Orphaned server task slots never released, eventually causing 503s.
- node-gyp Python symlinks falsely flagged as symlink-escape.
- Same base64 payload at multiple offsets reported multiple times.
- `RawContentRegexIndex` matched decoded string content instead of raw binary data.

## 1.0.0 (2026-04-10)

### Features

- Added a version command showing the binary version, traits revision, rule counts, and YARA rule count.
- Improved archive/container handling with more specific archive file types in rule evaluation.
- Added PE section offsets to analysis output.

### Bugfixes

- Cut false positives across embedded code, payload, package, Office, and archive analysis.
- Improved file-type detection so docs, templates, and other text are less likely to be misclassified as code.
- Fixed composite rule parsing/evaluation issues, including AST predicate handling and stricter validation of malformed shorthand rules.
- Refined severity for rust-based traits, especially around PE parsing issues and benign embedded content.

### Performance

- Skipped expensive string and embedded-code analysis for unknown text files.
- Reduced overhead in archive detection, sorting, and cache handling.

## 0.9.0 (2026-03-24)

### New Features

- Lua script detection: Added content-based heuristic to detect Lua scripts without `.lua` extension.
- Supply-chain taxonomy: New `objectives/supply-chain/` trait category with validated subdirectories: credential-theft, hidden-payload, impersonation, install-hook, metadata-anomaly, recon-exfil, trojanized. Moved out of `lateral-movement/` to properly distinguish package ecosystem attacks from network propagation.

## 0.8.0 (2026-03-24)

### New Features

- Library crate — Cleave can now be used as a Rust library, not just a CLI.
- Pickle analyzer — Detects malicious deserialization in `.pkl`, `.pickle`, and `.joblib` files by scanning for dangerous callables like `os.system`.
- CAB archive support.
- Bitcoin address validation — `--is bitcoin_addr` validates Legacy, P2SH, SegWit, and Taproot addresses with full checksum verification.
- Criticality filters — `--min-crit`, `--max-crit`, `--min-file-crit`, `--max-file-crit`.
- File-in-archive caching — Identical files across multiple archives are analyzed only once.
- Per-channel image entropy — R/G/B entropy for JPEG and PNG significantly improves steganography detection.
- Trait taxonomy expansion — New supply-chain objective and fleshed-out subcategories.

### Bug Fixes

- Precision overhaul — Eliminates false positives on HTML/SVG templates, bare PHP files, NSIS binaries, and `package.json` dotfile refs outside install hooks.
- PE overlay analysis — Signed executables no longer flag for their own Authenticode certificates.
- .NET embedded PEs — Downgraded to Notable; bundling native DLLs is normal behavior.
- Zip bomb threshold — Raised to 100 MB uncompressed to reduce false positives on well-compressed files.
- Stack overflows in recursive analysis paths fixed.

### Performance & Reliability

- Request cancellation — Server timeouts now halt analysis immediately rather than running it to completion.
- `/health` endpoint — Returns 503 when memory is exhausted or the thread pool is full.
- Memory and resource caps — Default limit set to 25% of system RAM; string extraction capped at 100K strings / 50 MB per file; VBA decompressor capped at 10 MB. Override memory limit with `CLEAVE_MAX_RSS_GB`.
- `make install` target added. Updated dependencies: zip 8.4, toml 1.1, cab 0.6 (new).

## 0.3.0 (2026-03-17)

### New Features

- Office document support — Initial OLE/Office doc analysis.
- Steganography detection — New steganography metrics and improved detection.
- Platform-aware filetype group auto-filtering.
- `--format=tiny` output mode — Minimal output format for scripting and pipelines.
- VBScript support — Analyze VBScript files.
- JPEG filetypes.
- Diagnostic HTTP endpoints — Added server endpoints for runtime diagnostics.
- `CLEAVE_LOGS_DIR` env var — Configurable log output directory.
- Platform/filetype inferencing for 3rd-party YARA queries.
- FreeBSD thread monitoring.
- `action.yaml` recognized as github-actions filetype.

### Performance

- jemalloc as default allocator for improved memory performance.
- Dynamic memory thresholds — Automatically adjust memory limits at runtime.
- Improved thread pooling and memory/cache protection.
- Faster YARA — Speed up YARA build and tier processing.
- Startup cache tuning and removal of mode from cache key.
- Efficiency tuning — Read-once I/O path, sampled benchmarks, and multiple rounds of perf tuning.
- AST processing deadline to prevent hangs on pathological inputs.

### Bug Fixes

- Fix aho-corasick overlap matching, producing incorrect results.
- Fix directory scanning with archives.
- Fix PE/zst detection.
- Fix m68k architecture identification.
- Make XOR extraction consistent across analysis paths.
