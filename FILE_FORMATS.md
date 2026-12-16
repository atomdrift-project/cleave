# Supported File Formats

cleave recognizes **173 file types** (identified by magic bytes, extension, filename, and content heuristics via `filefacts`), of which **171 are analyzed automatically**. The other two are skipped during directory walks: Markdown (`markdown`, analyzed when named directly) and OpenDocument (`odf`, recognized but not yet analyzed).

The `Type` column lists the canonical label reported in `--json` output.

## Binaries and Machine Code (8)

| Type | Format | Extensions | Description |
|---|---|---|---|
| `macho` | Mach-O | (none), `.dylib`, `.bundle`, `.macho` | macOS/iOS executable, library, or fat universal binary; decodes PyInstaller and Nuitka bundles it carries |
| `elf` | ELF | (none), `.so`, `.ko`, `.elf` | Unix/Linux executable, shared library, or kernel module; decodes PyInstaller and Nuitka bundles it carries |
| `pe` | PE | `.exe`, `.dll`, `.sys`, `.scr`, `.cpl`, `.ocx`, `.drv`, `.efi`, `.pyd` | Windows executable, DLL, driver, or EFI image; decodes NSIS, Inno Setup, PyInstaller, Nuitka, IExpress, and InstallShield installers it carries |
| `ne` | NE | (none) | 16-bit Windows New Executable |
| `static_lib` | Static library | `.a`, `.lib` | `ar` archive of relocatable objects |
| `dos_com` | DOS COM | `.com` | Headerless DOS executable |
| `shellcode` | Shellcode | (none) | Headerless x86/x86-64 position-independent code, recognized by its GetPC idiom or PEB read |
| `fat_boot_sector` | FAT boot sector | (none) | FAT12/16/32 volume boot record and its boot code |

## Bytecode (6)

| Type | Format | Extensions | Description |
|---|---|---|---|
| `java_class` | Java class | `.class` | Compiled Java bytecode |
| `python_bytecode` | Python bytecode | `.pyc`, `.pyo` | CPython compiled bytecode |
| `wasm` | WebAssembly | `.wasm` | WebAssembly module (Go/TinyGo/Rust/Emscripten target) |
| `dex` | DEX | `.dex` | Dalvik/ART executable bytecode |
| `beam` | Erlang/Elixir BEAM | `.beam` | Compiled BEAM VM bytecode |
| `rpyc` | Ren'Py script | `.rpyc`, `.rpymc` | Compiled Ren'Py script (pickled AST) |

## Source Code and Scripts (31)

Parsed with tree-sitter where wired up (22 source/script languages plus `makefile` and `batch`; 25 grammars, since C and C++ each have their own); otherwise identified by extension, filename, or shebang.

| Type | Language | Extensions | Tree-sitter |
|---|---|---|---|
| `python` | Python | `.py`, `.pyw`, `.pyi`, `.pth` | yes |
| `javascript` | JavaScript | `.js`, `.mjs`, `.cjs`, `.jsx`, `.jse`, `.jxa` | yes |
| `typescript` | TypeScript | `.ts`, `.tsx`, `.mts`, `.cts` | yes |
| `go` | Go | `.go` | yes |
| `rust` | Rust | `.rs` | yes |
| `c` | C / C++ / Asm / Pascal | `.c`, `.h`, `.cpp`, `.hpp`, `.cc`, `.cxx`, `.hxx`, `.hh`, `.inl`, `.idl`, `.asm`, `.s`, `.nasm`, `.pas`, `.dpr` | yes |
| `java` | Java | `.java` | yes |
| `kotlin` | Kotlin | `.kt`, `.kts` | yes |
| `csharp` | C# | `.cs` | yes |
| `swift` | Swift | `.swift`, `.swiftinterface` | yes |
| `objective_c` | Objective-C | `.m`, `.mm` | yes |
| `ruby` | Ruby | `.rb`, `.rbs`, `.gemspec`, `Rakefile`, `Gemfile` | yes |
| `php` | PHP | `.php`, `.php3`, `.php4`, `.php5`, `.php7`, `.phtml` | yes |
| `perl` | Perl | `.pl`, `.pm`, `.t`, `Makefile.PL` | yes |
| `lua` | Lua | `.lua`, `.nse` | yes |
| `shell` | Shell | `.sh`, `.bash`, `.zsh`, `.ksh`, `.csh`, `.tcsh`, `.dash`, `.fish`, `.command`, `.ebuild`, `.eclass`, `.envrc`, `PKGBUILD` | yes |
| `powershell` | PowerShell | `.ps1`, `.psm1`, `.psd1` | yes |
| `groovy` | Groovy / Gradle | `.groovy`, `.gradle` | yes |
| `scala` | Scala | `.scala`, `.sc` | yes |
| `zig` | Zig | `.zig` | yes |
| `elixir` | Elixir | `.ex`, `.exs` | yes |
| `batch` | Batch | `.bat`, `.cmd` | yes |
| `clojure` | Clojure | `.clj`, `.cljs`, `.cljc`, `.cljr`, `.edn`, `.bb` | yes |
| `applescript` | AppleScript | `.scpt`, `.applescript` | no |
| `vbs` | VBScript / VB.NET / WSH | `.vbs`, `.vbe`, `.wsf`, `.wsc`, `.wsh`, `.vb` | no |
| `jcl` | JCL | `.jcl` | no |
| `jsp` | JSP | `.jsp`, `.jspx` | no |
| `asp` | ASP / ASP.NET | `.asp`, `.aspx`, `.asa`, `.asax`, `.ascx`, `.ashx`, `.asmx` | no |
| `cfml` | ColdFusion | `.cfm`, `.cfc`, `.cfml` | no |
| `mirc` | mIRC | `.mrc` | no |
| `ircii` | ircII / EPIC | `.ircii` | no |

## Archives, Packages, and Disk Images (51)

Extracted recursively unless noted. Path-traversal and decompression-bomb guards apply.

| Type | Format | Extensions | Description |
|---|---|---|---|
| `zip` | ZIP | `.zip`, `.cbz`, `.pyz`, `.appx`, `.appxbundle`, `.msix`, `.msixbundle`, `.epub` | Generic ZIP and ZIP-based containers |
| `jar` | JAR / WAR / EAR | `.jar`, `.war`, `.ear` | Java archives |
| `apk_android` | Android | `.apk`, `.aab`, `.aar`, `.apks`, `.xapk` | Android application packages and libraries |
| `ipa` | iOS | `.ipa` | iOS application archive |
| `crx` | Chrome extension | `.crx` | Chrome extension archive |
| `xpi` | Firefox extension | `.xpi` | Mozilla Firefox extension archive |
| `vsix` | VS Code extension | `.vsix` | VS Code / Open VSX extension |
| `whl` | Python wheel | `.whl` | PEP 427 wheel distribution |
| `egg` | Python egg | `.egg` | Python egg archive |
| `python_sdist` | Python sdist | `.tar.gz`, `.zip` | Python source distribution (`PKG-INFO` at root) |
| `npm` | npm | `.tgz` | npm package tarball (`package/` layout) |
| `gem` | RubyGems | `.gem` | Ruby gem |
| `crate` | Rust crate | `.crate` | Cargo crate tarball |
| `nupkg` | NuGet | `.nupkg` | .NET NuGet package |
| `composer` | Composer | `.zip` | PHP Composer distribution (`composer.json` at root) |
| `phar` | PHAR | `.phar` | Native PHP archive |
| `go_module` | Go module | `.zip` | Go module distribution (`module@version/` layout) |
| `conda` | conda | `.conda` | conda package |
| `hex` | Hex | `.tar` | Erlang/Elixir Hex release package |
| `pub` | pub.dev | `.tar.gz` | Dart/Flutter source package (`pubspec.yaml` at root) |
| `cran` | CRAN | `.tar.gz` | R source package (`DESCRIPTION` at root) |
| `cpan` | CPAN | `.tar.gz` | Perl source distribution (`META.json` / `META.yml`) |
| `hackage` | Hackage | `.tar.gz` | Haskell source distribution (`.cabal` manifest) |
| `tar` | TAR | `.tar` | Uncompressed TAR archive |
| `tar.gz` | Gzip TAR | `.tar.gz`, `.tgz` | Gzip-compressed TAR archive |
| `tar.bz2` | Bzip2 TAR | `.tar.bz2`, `.tbz`, `.tbz2` | Bzip2-compressed TAR archive |
| `tar.xz` | XZ TAR | `.tar.xz`, `.txz` | XZ-compressed TAR archive |
| `tar.zst` | Zstd TAR | `.tar.zst`, `.tzst` | Zstandard-compressed TAR archive |
| `cpio` | CPIO | `.cpio` | ASCII CPIO archive |
| `7z` | 7-Zip | `.7z`, `.cb7` | 7-Zip archive |
| `rar` | RAR | `.rar`, `.cbr` | RAR archive |
| `cab` | Cabinet | `.cab`, `.msu` | Microsoft Cabinet archive |
| `msi` | Windows Installer | `.msi`, `.msp`, `.mst`, `.msm` | Windows Installer package or patch, with embedded PE extraction |
| `chm` | Compiled HTML Help | `.chm` | Microsoft CHM container |
| `asar` | Electron | `.asar` | Electron application archive |
| `rpa` | Ren'Py | `.rpa` | Ren'Py archive |
| `deb` | Debian | `.deb`, `.udeb` | Debian package |
| `rpm` | RPM | `.rpm`, `.srpm` | Red Hat package |
| `apk_alpine` | Alpine | `.apk` | Alpine Linux package (told apart from Android by container magic) |
| `pkg_arch` | Arch Linux | `.pkg.tar`, `.pkg.tar.zst`, `.pkg.tar.xz`, `.pkg.tar.gz` | Arch Linux package |
| `pkg_freebsd` | FreeBSD | `.pkg` | FreeBSD package (told apart from macOS by container magic) |
| `pkg_macos` | macOS installer | `.pkg` | macOS installer package (XAR) |
| `xbps` | Void Linux | `.xbps` | Void Linux package |
| `gentoo_binpkg` | Gentoo | `.gpkg.tar` | Gentoo binary package |
| `snap` | Snap | `.snap` | Ubuntu Snap package (SquashFS) |
| `flatpak` | Flatpak | `.flatpak` | Flatpak bundle (recognized and scanned as container; contents not unpacked yet) |
| `oci_image` | OCI / Docker image | `.tar` | `docker save` or OCI image layout |
| `iso` | ISO 9660 / UDF | `.iso` | Optical disc image |
| `dmg` | Apple Disk Image | `.dmg` | UDIF disk image |
| `vhd` | Virtual Hard Disk | `.vhd` | Fixed or sparse VHD |
| `squashfs` | SquashFS | `.squashfs`, `.sqsh` | Read-only filesystem image |

## Single-Stream Compression (7)

Decompressed and re-analyzed recursively.

| Type | Format | Extensions | Description |
|---|---|---|---|
| `gz` | Gzip | `.gz` | Gzip-compressed single file |
| `bz2` | Bzip2 | `.bz2` | Bzip2-compressed single file |
| `xz` | XZ | `.xz` | XZ-compressed single file |
| `lzma` | LZMA | `.lzma` | LZMA-alone compressed single file |
| `zst` | Zstandard | `.zst` | Zstandard-compressed single file |
| `deflate` | Raw deflate | (content) | Headerless deflate stream (e.g. .NET `DeflateStream`) inflating to code/script |
| `zlib` | Zlib stream | (content) | RFC 1950 zlib-wrapped deflate stream inflating to code/script |

## Documents, Text, and Data (13)

| Type | Format | Extensions | Description |
|---|---|---|---|
| `pdf` | PDF | `.pdf` | Portable Document Format |
| `rtf` | RTF | `.rtf` | Rich Text Format, with embedded object scanning |
| `ole_doc` | Legacy Office (OLE2) | `.doc`, `.dot`, `.xls`, `.xlt`, `.xla`, `.ppt`, `.pps`, `.pot`, `.ppa`, `.msg` | Legacy Microsoft Office, with VBA macro extraction |
| `ooxml` | Modern Office (OOXML) | `.docx`, `.docm`, `.dotx`, `.dotm`, `.xlsx`, `.xlsm`, `.xltx`, `.xltm`, `.xlam`, `.pptx`, `.pptm`, `.potx`, `.potm`, `.ppsx`, `.ppsm`, `.ppam`, `.sldx`, `.sldm` | Microsoft Office 2007+ |
| `html` | HTML | `.html`, `.htm`, `.hta` | HTML document and HTML Application |
| `postscript` | PostScript | `.ps`, `.eps`, `.epsf` | PostScript or EPS |
| `tex` | TeX / LaTeX | `.tex`, `.sty`, `.ltx`, `.dtx` | TeX source |
| `ics` | iCalendar | `.ics`, `.vcs` | iCalendar / vCalendar schedule document |
| `vcf` | vCard | `.vcf`, `.vcard` | vCard contact card |
| `markdown` | Markdown | `.md`, `.markdown`, `.mdx`, `.qmd`, `.rmd`, `.rnw` | Analyzed when named directly; skipped in directory walks |
| `odf` | OpenDocument | `.odt`, `.ods`, `.odp`, `.odg` (and templates) | Recognized; not analyzed yet |
| `text` | Plain text | `.txt`, `.text`, `.log`, `.csv`, `.tsv`, `.rst`, `.adoc`, `.pod`, `LICENSE`, `COPYING`, `.npmrc`, `.yarnrc`, `.editorconfig` | Fallback text handling, also for config syntaxes and languages without an analyzer of their own (`.toml`, `.ini`, `.conf`, `.css`, `.sql`, `.proto`, `.nix`, `.hs`, `.erl`, `.nsi`, …) |
| `data` | Opaque data | `.dat`, `.bin`, `.db`, `.payload`, `.raw`, `.rom`, `.ser`, `.map` | Likely-encoded payloads (XOR, base64, AES), source maps, PCI option ROMs, and CD boot images |

## Manifests, Lockfiles, and Configuration (32)

| Type | Format | Filename / Extension | Description |
|---|---|---|---|
| `package.json` | npm manifest | `package.json` | Node.js package manifest |
| `package-lock.json` | npm lockfile | `package-lock.json` | npm dependency lockfile |
| `yarn.lock` | Yarn lockfile | `yarn.lock` | Yarn dependency lockfile |
| `pnpm-lock.yaml` | pnpm lockfile | `pnpm-lock.yaml` | pnpm dependency lockfile |
| `gyp` | node-gyp | `binding.gyp`, `.gyp`, `.gypi` | Build manifest whose command expansions run at install |
| `cargo.toml` | Cargo manifest | `Cargo.toml` | Rust package manifest |
| `cargo.lock` | Cargo lockfile | `Cargo.lock` | Rust dependency lockfile |
| `pyproject.toml` | Python manifest | `pyproject.toml` | Python project manifest |
| `requirements.txt` | pip requirements | `requirements.txt` | Python pip dependency pins |
| `poetry.lock` | Poetry lockfile | `poetry.lock` | Python Poetry lockfile |
| `pipfile.lock` | Pipenv lockfile | `Pipfile.lock` | Python Pipenv lockfile |
| `pkg_info` | Package metadata | `PKG-INFO`, `METADATA`, `META.json`, `metadata.json` | Python distribution and CPAN metadata |
| `gemfile.lock` | Bundler lockfile | `Gemfile.lock` | Ruby Bundler lockfile |
| `composer.json` | Composer manifest | `composer.json` | PHP package manifest |
| `composer.lock` | Composer lockfile | `composer.lock` | PHP dependency lockfile |
| `go.mod` | Go manifest | `go.mod` | Go module manifest |
| `go.sum` | Go checksums | `go.sum` | Go module checksum database |
| `src_info` | Arch metadata | `.SRCINFO` | Arch/AUR package metadata |
| `chrome_manifest` | Chrome extension | `manifest.json` | Chrome extension manifest (permission analysis) |
| `vsix_manifest` | VS Code extension | `extension.vsixmanifest` | VSIX manifest |
| `github_actions` | GitHub Actions | `.github/workflows/*.yml`, `action.yml` | CI/CD workflow or action definition |
| `systemd_service` | systemd | `.service`, `.service.d/*.conf` | systemd service unit |
| `desktop_entry` | XDG desktop entry | `.desktop` | freedesktop.org launcher or autostart entry |
| `lnk` | Windows shortcut | `.lnk` | Windows Shell Link |
| `reg` | Windows registry | `.reg` | `regedit` export |
| `plist` | Property list | `.plist`, `.resx`, `.mobileconfig`, `.webloc`, `.inetloc`, `.fileloc`, `.terminal` | macOS/iOS property list (binary, XML, or OpenStep) |
| `nib` | Interface Builder nib | `.nib` | Compiled AppKit/UIKit object graph |
| `json` | JSON | `.json`, `.code-workspace` | Generic JSON |
| `yaml` | YAML | `.yaml`, `.yml`, `.tbd` | Generic YAML and text-based dylib stubs |
| `xml` | XML | `.xml`, `.xaml`, `.xsd`, `.xsl`, `.xslt`, `.wsdl`, `.config`, `.settings`, `.nuspec`, `.csproj`, `.vbproj`, `.fsproj`, `.vcxproj`, `.proj`, `.props`, `.targets`, `.xib`, `.storyboard`, `.settingcontent-ms`, `.library-ms`, `.searchconnector-ms` | Generic XML, MSBuild projects, Interface Builder sources, and Windows shell documents |
| `yara` | YARA rules | `.yar`, `.yara` | YARA rule source |
| `registry` | Registry metadata | `*.registry.json` | Package-registry account of a release |

## Build Files (4)

| Type | Format | Filename / Extension | Description |
|---|---|---|---|
| `makefile` | Makefile | `Makefile`, `GNUmakefile`, `.mk`, `.mak`, `meson.build`, `meson.options` | GNU Make (tree-sitter) and Meson build files |
| `dockerfile` | Dockerfile | `Dockerfile`, `Containerfile`, `Dockerfile.*`, `.dockerfile` | Container image build definition |
| `cmake` | CMake | `CMakeLists.txt`, `.cmake` | CMake build script |
| `pbxproj` | Xcode project | `project.pbxproj` | Xcode targets, build phases, and build scripts |

## Images, Media, and Fonts (15)

| Type | Format | Extensions |
|---|---|---|
| `png` | PNG | `.png` |
| `jpeg` | JPEG | `.jpg`, `.jpeg`, `.jpe`, `.jfif` |
| `gif` | GIF | `.gif` |
| `bmp` | BMP | `.bmp`, `.dib` |
| `webp` | WebP | `.webp` |
| `tiff` | TIFF | `.tif`, `.tiff` |
| `avif` | AVIF | `.avif`, `.avifs` |
| `ico` | Icon / cursor | `.ico`, `.cur` |
| `ani` | Animated cursor | `.ani` |
| `svg` | SVG | `.svg` (scanned as XML; can carry script) |
| `wav` | WAV audio | `.wav`, `.wave` |
| `aiff` | AIFF audio | `.aif`, `.aiff`, `.aifc` |
| `mp3` | MP3 audio | `.mp3` |
| `mp4` | MP4 / QuickTime | `.mp4`, `.m4a`, `.m4v`, `.mov` |
| `font` | Fonts | `.ttf`, `.otf`, `.ttc`, `.otc`, `.woff`, `.woff2`, `.eot` |

## Serialized Data, Models, and Signatures (6)

| Type | Format | Extensions | Description |
|---|---|---|---|
| `pickle` | Python pickle | `.pkl`, `.pickle`, `.joblib`, `.debug_pkl`, `.doctree` | Serialized Python objects, with deserialization-attack detection |
| `nrbf` | .NET BinaryFormatter | (none) | MS-NRBF serialized stream |
| `gguf` | GGUF model | `.gguf` | llama.cpp model metadata and tensor index (header only; weights are not scanned) |
| `pgp_signature` | OpenPGP signature | `.sig`, `.asc`, `.sign` | Detached release signature |
| `certificate_signature` | Certificate signature | (none) | Detached X.509 signature sidecar |
| `image4_trustcache` | Apple trust cache | `.im4p`, `.trustcache` | Image4 trust cache of code-directory hashes (identified by content; other Image4 payloads are `data`) |
