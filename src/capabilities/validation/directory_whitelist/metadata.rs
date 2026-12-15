//! Allowed subdirectories of every `metadata/` category.

/// Allowed top-level subdirectories in metadata/
///
/// These represent neutral file-structure metadata with no behavioral implication.
/// Behavioral detection (supply-chain indicators, masquerade detection, etc.)
/// belongs in objectives/, not here.
///
/// Update this list AND TAXONOMY.md when adding new metadata categories.
pub(super) const ALLOWED_METADATA: &[&str] = &[
    "archive",           // Archive container properties and member fields
    "path",              // Scanned file's name and location: base, dir, ext
    "arch",              // CPU architecture detection (x86, ARM, MIPS, IoT)
    "binary",            // Binary internals (sections, debug, framework, installer, metrics)
    "build",             // Build system detection (cmake, cargo, docker, CI/CD)
    "document",          // Document format internals (office, PDF, RTF, OLE, HTML)
    "catalog",  // Files that are a table of something (rule sets, vocabularies, registries)
    "encoding", // Encoded content: base64, hex, xor, escapes, and their shapes
    "entropy",  // Whole-file byte entropy
    "format",   // Format identification read from the bytes
    "line",     // Line geometry: one-liners, very long lines
    "magic",    // Magic byte signatures
    "mismatch", // The bytes contradict the type the name claims
    "parent",   // Type of the file an anonymous leaf is part of
    "size",     // File size and emptiness
    "font",     // Font container structure (table directory, coverage, validity)
    "media",    // Media-container structure (coverage, stowaway classification)
    "hardening", // Security hardening features (sandbox, seccomp, pledge)
    "image",    // Image-specific neutral measurements (entropy, edge density)
    "import",   // Dependencies/imports (auto-generated)
    "installer", // Installer layout, configuration, and other properties
    "lang",     // Language, compiler, encoding detection
    "library",  // Library/framework detection (react, vue, jquery, etc.)
    "package",  // Package ecosystem metadata & project quality
    "permission", // Declared permissions and extension authority
    "registry", // Package-registry record facts (ecosystem, age, adoption, deprecation)
    "signature", // Code signatures by trust state, certificates, entitlements
    "text-distribution", // Whole-file character, token, and text distributions
    "vendor",   // Vendor identification (Apple, Microsoft, FSF, etc.)
];

/// Allowed subdirectories in metadata/binary/
///
/// Binary internals — traits that require parsing binary headers (PE, ELF, Mach-O).
/// Magic bytes belong in magic/, a name or extension in path/, not here.
/// Document parsing (OLE, OOXML, PDF) belongs in document/, not here.
///
/// Prefer technology-neutral subdirectory names. Technology names belong in filenames.
/// One organizing axis: the ANATOMY of the binary format. Each entry names a
/// PART of the artifact and holds facts about that part. The rule that settles
/// placement is in TAXONOMY.md: a directory holds facts about a part of the
/// format, never facts about what the contents of that part MEAN.
///   "the import table has three entries"  -> symbols
///   "it imports GetProcAddress"           -> micro-behaviors/
///   "its exports impersonate version.dll" -> objectives/ (sideload)
///   "those exports are libcurl's ABI"     -> well-known/lib/
pub(super) const ALLOWED_METADATA_BINARY: &[&str] = &[
    // -- the format's parts -------------------------------------------------
    "header",      // Machine, characteristics, timestamps, entry point, malformed fields
    "section",     // Sections: names, count, size, entropy, permissions, alignment
    "symbols",     // Shape of the import/export/symbol tables (counts, ordinals, stripping)
    "code",        // The code itself: basic blocks, functions, complexity, code size
    "instruction", // Instruction-level patterns (indirect calls, CPUID)
    "resource",    // Embedded resources
    "linking",     // Dynamic dependencies, RPATH/RUNPATH, delay-load
    "debug",       // Debug directories and symbol files (PDB, DWARF)
    "layout",      // Whole-file structure: overlay, embedded payloads, bundles
    "bundle",      // Bundle-format structure (Info.plist, CFBundleIdentifier, XPC, launchd)
    "provenance",  // Build origin: toolchain/compiler markers, source-tree and VCS idents
];

/// Allowed subdirectories in metadata/document/
///
/// Document internals — traits that require document parsing (OLE, OOXML, PDF objects).
/// Binary parsing belongs in binary/, file identification in file/.
pub(super) const ALLOWED_METADATA_DOCUMENT: &[&str] = &[
    "chm",    // Compiled HTML Help (ITSF/ITSP/PMGL)
    "html",   // HTML structure
    "office", // Office documents (VBA, OOXML, ActiveMime)
    "ole",    // OLE compound documents
    "pdf",    // PDF structure
    "rtf",    // RTF analysis
];

/// Allowed subdirectories in metadata/catalog/
pub(super) const ALLOWED_METADATA_CATALOG: &[&str] = &[
    "api-completion",
    "encoded-download",
    "exploit",
    "file-type",
    "github-issue",
    "install-entry",
    "kernel-header",
    "module-index",
    "network",
    "package",
    "pattern-rules",
    "persistence-path",
    "policy",
    "rule-severity",
    "service",
    "shell-completion",
    "threat-pattern",
    "unicode",
    "vocabulary",
];

/// Allowed subdirectories in metadata/encoding/
pub(super) const ALLOWED_METADATA_ENCODING: &[&str] = &[
    "base64",
    "compression",
    "container",
    "escape",
    "hex",
    "shape",
    "unicode-escape",
    "url",
    "wide",
    "xor",
    "xor-readable",
];

/// Allowed subdirectories in metadata/encoding/base64/ (a whole blob or a token)
pub(super) const ALLOWED_METADATA_ENCODING_BASE64: &[&str] = &["blob", "token"];

/// Allowed subdirectories in metadata/encoding/hex/ (a whole blob or a token)
pub(super) const ALLOWED_METADATA_ENCODING_HEX: &[&str] = &["blob", "token"];

/// Allowed subdirectories in metadata/encoding/shape/
pub(super) const ALLOWED_METADATA_ENCODING_SHAPE: &[&str] = &[
    "alphabet",
    "character",
    "fragment",
    "high-bit",
    "offset",
    "script",
];

/// Allowed subdirectories in metadata/format/
pub(super) const ALLOWED_METADATA_FORMAT: &[&str] = &[
    "android-package-database",
    "apache-autoindex",
    "apparmor",
    "appcompat",
    "apple-configuration-profile",
    "appx",
    "browser-extension",
    "browser-history",
    "checksum",
    "classified-prompt-record",
    "command-input-corpus",
    "conformance",
    "console-font",
    "crash-dump",
    "database-dump",
    "dbus",
    "desktop-entry",
    "firmware",
    "geolocation",
    "iso",
    "log",
    "managed-runtime",
    "markup",
    "media",
    "native-executable",
    "news",
    "patch",
    "polyglot",
    "record-sequence",
    "registry-script",
    "scanner-manifest",
    "security-corpus",
    "serialization",
    "service",
    "source-header",
    "source-map",
    "structured",
    "swf",
    "test-signature",
    "threat-intelligence",
    "virtual-disk",
    "vsix",
    "windows-shell",
    "wordlist",
];

/// Allowed subdirectories in metadata/magic/
pub(super) const ALLOWED_METADATA_MAGIC: &[&str] = &["identity", "numbers"];

/// Allowed subdirectories in metadata/parent/
pub(super) const ALLOWED_METADATA_PARENT: &[&str] = &[
    "binaries",
    "documents",
    "examples",
    "manifests",
    "scripts",
    "source",
];

/// Allowed subdirectories in metadata/path/
///
/// The scanned file's name and location, split as Go's `path` package splits a
/// path: `Base`, `Dir`, and `Ext`. Rules here read only the path; the
/// `metadata-path-content` validator rejects one that reads the bytes. A name
/// only one project ships belongs in well-known/ with that project.
pub(super) const ALLOWED_METADATA_PATH: &[&str] = &[
    "base", // Final element: conventional names and name shapes
    "dir",  // Directories above the file: shared layouts and directory names
    "ext",  // Suffix only, a double extension included
];

/// Allowed subdirectories in metadata/path/base/
pub(super) const ALLOWED_METADATA_PATH_BASE: &[&str] = &[
    "development",    // Build and tooling names (PKGBUILD, build.zig)
    "document-theme", // Business-document wording in an executable's name
    "identity",       // Conventional names no single project owns (package.json)
    "library",        // Library names shared by several projects
    "name-form",      // Open spellings: hashes, versions, random tokens
    "package-hook",   // Package lifecycle script names (postinstall.js)
    "source",         // Source module names
    "testing",        // Test file naming conventions
];

/// Allowed subdirectories in metadata/path/dir/
pub(super) const ALLOWED_METADATA_PATH_DIR: &[&str] = &[
    "development",  // Source-tree layouts (src/, dist/, testdata/)
    "installation", // Installer and package-hook directories
    "name",         // Directory names anywhere above the file (tests/, examples/)
    "storage",      // Data and cache directories
    "system",       // System layouts (xsessions/, systemd/)
];

/// Allowed subdirectories in metadata/path/ext/
pub(super) const ALLOWED_METADATA_PATH_EXT: &[&str] = &[
    "architecture", // CPU-suffixed names (.mpsl, .arm7)
    "asset",        // Media, font, and UI resource extensions
    "bundle",       // Bundle and game-content extensions
    "declaration",  // Declaration and stub extensions (.d.ts)
    "encrypted",    // Extensions ransomware and encryptors leave (.locked)
    "executable",   // Executable and loadable extensions, double extensions
    "identity",     // Format extensions (.md, .whl, .dll)
    "package",      // Package and installer extensions (.deb, .msi)
    "source",       // Source-language extensions
    "typelib",      // Type library extensions (.tlb, .winmd)
];

/// Allowed subdirectories in metadata/archive/
pub(super) const ALLOWED_METADATA_ARCHIVE: &[&str] = &[
    "compression",
    "encryption",
    "layout",
    "member",
    "parsing",
    "profile",
    "serialization",
];

/// Allowed subdirectories in metadata/arch/
pub(super) const ALLOWED_METADATA_ARCH: &[&str] = &[
    "arm", "arm64", "hexagon", "iot", "ppc", "s390", "sparc", "x86",
];

/// Allowed subdirectories in metadata/build/
pub(super) const ALLOWED_METADATA_BUILD: &[&str] = &[
    "architecture",
    "archive",
    "artifact",
    "autotools",
    "bazel",
    "bun",
    "bundler",
    "ci",
    "circleci",
    "cmake",
    "codegen",
    "compiler",
    "conda",
    "config",
    "debug",
    "docker",
    "ecosystem",
    "environment",
    "framework",
    "generated",
    "gitlab-ci",
    "jenkins",
    "kernel",
    "make",
    "makefile-shape",
    "manifest",
    "maturin",
    "meson",
    "minifier",
    "msbuild",
    "nix",
    "ocaml",
    "openra",
    "package",
    "package-builder",
    "packer",
    "pip",
    "protector",
    "recognized-contexts",
    "reproducible",
    "scaffold",
    "transpiler",
    "vcs",
    "vm-image",
    "wasi",
    "xcode",
];

/// Allowed subdirectories in metadata/hardening/
pub(super) const ALLOWED_METADATA_HARDENING: &[&str] =
    &["build", "layout", "memory", "mitigation", "sandbox"];

/// Allowed subdirectories in metadata/import/
pub(super) const ALLOWED_METADATA_IMPORT: &[&str] = &[
    "builtin",
    "count",
    "framework",
    "jvm",
    "library",
    "module",
    "ordinal",
    "package",
];

/// Allowed subdirectories in metadata/installer/
pub(super) const ALLOWED_METADATA_INSTALLER: &[&str] =
    &["builder", "layout", "plugin", "product", "recognition"];

/// Allowed subdirectories in metadata/vendor/
pub(super) const ALLOWED_METADATA_VENDOR: &[&str] = &["copyright", "identity", "os", "string"];

/// Every metadata/ category with its allowed children. A category absent from
/// this table may hold no subdirectories at all, so a new branch anywhere in
/// metadata/ needs a reviewed entry here first.
pub(super) const METADATA_CHILDREN: &[(&str, &[&str])] = &[
    ("archive", ALLOWED_METADATA_ARCHIVE),
    ("arch", ALLOWED_METADATA_ARCH),
    ("binary", ALLOWED_METADATA_BINARY),
    ("build", ALLOWED_METADATA_BUILD),
    ("document", ALLOWED_METADATA_DOCUMENT),
    ("catalog", ALLOWED_METADATA_CATALOG),
    ("encoding", ALLOWED_METADATA_ENCODING),
    ("encoding/base64", ALLOWED_METADATA_ENCODING_BASE64),
    ("encoding/hex", ALLOWED_METADATA_ENCODING_HEX),
    ("encoding/shape", ALLOWED_METADATA_ENCODING_SHAPE),
    ("format", ALLOWED_METADATA_FORMAT),
    ("magic", ALLOWED_METADATA_MAGIC),
    ("parent", ALLOWED_METADATA_PARENT),
    ("font", ALLOWED_METADATA_FONT),
    ("hardening", ALLOWED_METADATA_HARDENING),
    ("image", ALLOWED_METADATA_IMAGE),
    ("import", ALLOWED_METADATA_IMPORT),
    ("installer", ALLOWED_METADATA_INSTALLER),
    ("lang", ALLOWED_METADATA_LANG),
    ("media", ALLOWED_METADATA_MEDIA),
    ("package", ALLOWED_METADATA_PACKAGE),
    ("path", ALLOWED_METADATA_PATH),
    ("path/base", ALLOWED_METADATA_PATH_BASE),
    ("path/dir", ALLOWED_METADATA_PATH_DIR),
    ("path/ext", ALLOWED_METADATA_PATH_EXT),
    ("permission", ALLOWED_METADATA_PERMISSION),
    ("signature", ALLOWED_METADATA_SIGNATURE),
    ("vendor", ALLOWED_METADATA_VENDOR),
];

/// Allowed subdirectories in metadata/image/
///
/// Image-specific neutral measurements. File identity (PNG/JPEG magic,
/// extension) belongs in metadata/magic/ or metadata/format/. Document container image references
/// belong in metadata/document/. Embedded creation provenance (C2PA content
/// credentials) needs the container parsed, so it lives under
/// metadata/binary/provenance/ with the other structure-derived facts.
pub(super) const ALLOWED_METADATA_IMAGE: &[&str] = &[
    "pixel",    // Measurements over the decoded pixels (entropy, histogram, channels, edges)
    "segment",  // Size and shape of the container's own metadata segments (JPEG COM, APP1)
    "trailing", // Bytes carried past the end of the image proper (after EOI / IEND)
];

/// Allowed subdirectories in metadata/font/
///
/// Font container structure, as reported by filefacts's sfnt/WOFF/EOT walk:
/// which container it is, whether the table directory is self-consistent, and
/// whether every byte in the file is claimed by a table. Legacy console-font
/// signatures such as CPI/PSF headers are file-format markers under
/// metadata/format/console-font; they do not describe this table-level
/// structure. Neutral measurements only — the masquerade and stowaway
/// *objectives* built on them live under `objectives/evasion/masquerade/` and
/// `objectives/anti-static/`.
/// Allowed subdirectories in metadata/media/
///
/// Shared structural facts for every passive container that can carry a
/// payload — fonts, images, audio, video. filefacts reports which bytes each
/// format's own structure accounts for; these describe the remainder. Neutral
/// measurements only, as with `font/`: the masquerade and stowaway objectives
/// built on them live under `objectives/`.
pub(super) const ALLOWED_METADATA_MEDIA: &[&str] = &[
    "container", // Container identity and whether its structure is self-consistent
    "layout",    // Byte coverage: holes, trailing data, and what fills them
];

pub(super) const ALLOWED_METADATA_FONT: &[&str] = &[
    "container", // Parsed sfnt/WOFF/EOT identity and header/table-directory validity
    "layout",    // Byte coverage: gaps, trailing data, oversized private tables
];

/// Allowed subdirectories in metadata/lang/
///
/// Language, compiler, and encoding detection.
/// Build orchestration (cmake, docker, CI/CD) belongs in build/, not here.
pub(super) const ALLOWED_METADATA_LANG: &[&str] = &[
    "charset",             // Character repertoires and ordered alphabets
    "country",             // Country code and geographic selector evidence
    "translation",         // Localization message and translation catalogs
    "compiled",            // Compiled language detection
    "compiler",            // Compiler identification
    "encoding",            // Text encoding of source/strings (unicode, wide)
    "generated",           // Emitted by a code generator rather than hand-written
    "runtime",             // Language runtime markers left in a compiled binary
    "go-build",            // Go build specifics
    "javascript-features", // JavaScript language features
    "linking",             // Linker properties
    "locale",              // Localization resources and locale-specific keyword tables
    "natural",             // Natural-language and writing-script detection (English, Han)
    "optimization",        // Optimization flags
    "scripted",            // Scripted language detection
    "security",            // Language security features
    "shebang",             // Shebang detection
    "source",              // Source language identification
    "upstream",            // Belongs to a recognized upstream project tree
    "version",             // Language version detection
];

/// Allowed subdirectories in metadata/package/
///
/// Package ecosystem metadata and project quality indicators.
/// Behavioral supply-chain detection belongs in objectives/supply-chain/, not here.
pub(super) const ALLOWED_METADATA_PACKAGE: &[&str] = &[
    "config",         // Configuration file detection
    "completeness",   // Whether the package carries the trappings of a maintained project
    "contributors",   // Contributor metadata
    "dependencies",   // Dependency analysis
    "documentation",  // Documentation presence
    "error-handling", // Error handling patterns
    "files",          // File counts and types
    "help",           // Help/usage interface
    "integrity",      // Checksums, lockfile hashes, and signature-manifest agreement
    "keywords",       // Package keywords
    "license",        // License detection
    "logging",        // Logging patterns
    "maintainers",    // Maintainer counts
    "manager",        // Package-manager fingerprints (homebrew, composer)
    // Manifest fields, each at the ML-visible level rather than buried under a
    // `manifest/` container: its former siblings (keywords, license, scripts,
    // dependencies) are manifest fields too, so the level separated nothing
    // while spending the last visible segment.
    "agent-skill",    // Agent skill manifests (SKILL.md frontmatter and friends)
    "author",         // Manifest author field
    "cargo-windows",  // Cargo manifest Windows-specific fields
    "compat",         // Declared compatibility fields
    "description",    // Manifest description field
    "ecosystem",      // Ecosystem-identifying manifest fields
    "empty",          // Absent or empty manifest fields
    "entrypoint",     // Declared entry point (main, bin, exports)
    "freeform",       // Unconstrained manifest text fields
    "homepage",       // Manifest homepage field
    "injective",      // Manifest fields carrying injected content
    "inline-script",  // Scripts written inline in a manifest field
    "name",           // Manifest name field
    "placeholder",    // Unedited placeholder field values
    "publishing",     // Publishing and registry fields
    "pypi",           // PyPI-specific manifest fields
    "repository",     // Manifest repository field
    "runtime",        // Declared runtime/engine fields
    "security-label", // Declared security labels
    "tracking",       // Analytics/tracking declarations
    "vendor",         // Vendor-identifying manifest fields
    "version",        // Manifest version field
    "workspace",      // Workspace/monorepo manifest fields
    "metrics",        // Code metrics
    "scaffold",       // Unedited `npm init` scaffolding published as-is
    "scripts",        // Package scripts
    "testing",        // Testing detection
    "versioning",     // Version detection
];

/// Allowed subdirectories in metadata/permission/
///
/// Declared permission and extension authority metadata. Provider/ecosystem
/// belongs in filenames (browser.yaml, vscode.yaml), not directories.
/// Behavioral abuse chains belong in objectives/.
pub(super) const ALLOWED_METADATA_PERMISSION: &[&str] = &[
    "activation",    // Auto-activation and lifecycle triggers
    "active-tab",    // Browser activeTab authority
    "alarm",         // Timers/alarms extension authority
    "bookmark",      // Bookmark access authority
    "capture",       // Screen, tab, media, and display capture authority
    "clipboard",     // Clipboard read/write authority
    "cookie",        // Cookie read/write/watch authority
    "debugger",      // Browser/debugger attachment authority
    "dom",           // Page DOM script/style injection authority
    "download",      // Download API authority
    "extension-api", // Generic extension host API context markers
    "extension-id",  // Extension identifier lists/maps
    "history",       // Browser history/top-sites authority
    "host",          // Host/origin authority and broad host access
    "identity",      // OAuth and identity permission declarations
    "management",    // Extension-management authority
    "manifest",      // Extension manifest structure and manifest-only fields
    "network",       // Request interception/filtering/modification authority
    "prose",         // Permission-request wording as it appears to the user
    "offscreen",     // Offscreen document authority
    "runtime",       // Runtime lifecycle callbacks and extension context
    "storage",       // Extension storage authority
    "telemetry",     // Extension telemetry/event reporting authority
    "uri",           // URI handler and OAuth callback authority
    "workspace",     // Workspace/file access authority
];

/// Allowed subdirectories in metadata/signature/
///
/// The first four are trust states the engine fills (`analyzers::signature`);
/// a trait there builds only on findings in the same state. The rest describe
/// signatures without vouching for a signer. Vendor identification by
/// non-signature means belongs in vendor/, not here.
pub(super) const ALLOWED_METADATA_SIGNATURE: &[&str] = &[
    "verified",       // Verified to a pinned root; the only state suppressions may cite
    "self-signed",    // Verifies, but nothing vouches for the certificate
    "unverified",     // Unpinned CA, or no verdict reachable
    "invalid",        // Bad signature or tampered file, and the verdicts on them
    "absent",         // No signature where one is expected
    "ad-hoc",         // Mach-O ad-hoc: integrity without identity
    "claim",          // Signer names matched as text; proves nothing
    "certificate",    // Certificate properties: key strength, pinned compromised certs
    "entitlements",   // Code entitlements (macOS/iOS, Android)
    "code-directory", // Identifiers claimed inside Apple CodeDirectory
    "resource",       // Code-signature resource manifest structure
    "script",         // Script signature-block markers; they do not verify trust
];
