//! Programs a shell script holds in its own text: heredocs and here-strings.
//!
//! `python3 - "$1" 2>/dev/null <<'PY'`, `cat <<EOF | sudo bash -s -- x`,
//! `perl <<< '...'` and `ruby -e "$(cat <<'RB'` all hand source to an
//! interpreter without a file. A pattern over the text cannot follow the ways a
//! shell lets that be written, so this reads one command line as the shell
//! does: words, quotes, redirections in any order, pipelines, substitutions and
//! continued lines. It then asks whether the command that gets the text runs it
//! (`python3 -`) or only reads it (`python3 report.py`).
//!
//! A heredoc saved as a script (`cat > /tmp/x.py <<EOF`) counts too: what runs
//! it may be anywhere.

use super::{MAX_INTERP_SNIPPETS, closing_quote};
use crate::analyzers::FileType;
use rustc_hash::FxHashMap;
use std::ops::Range;

/// How far to look for the end of a `$(...)`, `${...}` or backquoted word. One
/// that runs on longer is read as commands of its own.
const MAX_EXPANSION: usize = 1024;

/// How much of a variable's value to search for an interpreter.
const MAX_VALUE: usize = 256;

/// The words of a command searched for an interpreter, past `sudo -u x env ...`.
const MAX_WORDS: usize = 64;

/// The commands a heredoc is followed through: `cat <<EOF | tee log | sh`.
const MAX_PIPELINE: usize = 8;

/// The programs one command line is given.
pub(super) struct Programs {
    /// Each program's language and where its source lies.
    pub(super) bodies: Vec<(FileType, Range<usize>)>,
    /// Where to go on reading. Shell text is read again, for the interpreters
    /// it runs in turn; any other language is skipped.
    pub(super) resume: usize,
}

/// A script being searched, line by line, for the programs it holds.
pub(super) struct Script<'a> {
    text: &'a str,
    /// Variables assigned an interpreter anywhere in the script
    /// (`PY=$(command -v python3)`), found when a command first needs them.
    variables: Option<FxHashMap<&'a str, Interpreter>>,
    /// Files an interpreter is told to run anywhere in the script
    /// (`python3 "$tmp"`), found when a saved heredoc first needs them.
    run_files: Option<FxHashMap<&'a str, Interpreter>>,
    /// The end of the last command line read. Lines continued by a backslash
    /// are read together, once.
    read_to: usize,
    /// The bytes that may still be read in search of delimiters, so that a
    /// file of heredocs that never end takes linear time.
    budget: usize,
}

impl<'a> Script<'a> {
    pub(super) const fn new(text: &'a str) -> Self {
        Self {
            text,
            variables: None,
            run_files: None,
            read_to: 0,
            budget: text.len().saturating_mul(MAX_INTERP_SNIPPETS),
        }
    }

    /// The programs given to the command line starting at `start`, or `None`
    /// when it has none.
    pub(super) fn programs_at(&mut self, start: usize) -> Option<Programs> {
        if start < self.read_to {
            return None;
        }
        let end = logical_line_end(self.text, start);
        self.read_to = end;
        let line = self.text.get(start..end)?;
        if !line.contains("<<") {
            return None;
        }
        let parsed = Parser::parse(self.text, start..end);
        let programs = self.programs(&parsed);
        if programs.is_some() {
            return programs;
        }
        // The line may have begun inside a quote that an earlier one opened,
        // as in `}' | python3 - <<EOF`. Then its first quote closes that one.
        let quote = line.find(parsed.open_quote?)?;
        self.programs(&Parser::parse(self.text, start + quote + 1..end))
    }

    fn programs(&mut self, parsed: &Parser<'_>) -> Option<Programs> {
        let commands = &parsed.commands;
        let mut uses: Vec<Option<Use<'_>>> = Vec::new();
        uses.resize_with(parsed.heredocs.len(), || None);
        let mut bodies = Vec::new();
        for at in 0..commands.len() {
            let Some((input, how)) = self.program_of(commands, at) else {
                continue;
            };
            match (input, how) {
                (Input::Heredoc(index), how) => uses[*index] = Some(how),
                (Input::Text(range), Use::Runs(language)) => bodies.push((language, range.clone())),
                _ => {}
            }
        }

        // The bodies follow the line in the order their operators appear.
        let next_line = line_after(self.text, parsed.end);
        let mut resume = next_line;
        let mut body_start = next_line;
        let used = uses.iter().rposition(Option::is_some).map_or(0, |i| i + 1);
        for (heredoc, how) in parsed.heredocs.iter().zip(uses).take(used) {
            if self.budget == 0 {
                break;
            }
            let (body, after) = heredoc.body(self.text, body_start);
            self.budget = self.budget.saturating_sub(body.len());
            let language = match how {
                Some(Use::Runs(language)) => Some(language),
                Some(Use::Saves(name)) => self.script_language(name, &self.text[body.clone()]),
                None => None,
            };
            if let Some(language) = language {
                if let Some(after) = after
                    && language != FileType::Shell
                    && resume == body.start
                {
                    resume = after;
                }
                bodies.push((language, body));
            }
            // An unfinished heredoc takes the rest of the file.
            let Some(after) = after else { break };
            body_start = after;
        }
        (!bodies.is_empty()).then_some(Programs { bodies, resume })
    }

    /// The text the command at `at` runs or saves, and which it does.
    fn program_of<'c>(
        &mut self,
        commands: &'c [Command],
        at: usize,
    ) -> Option<(&'c Input, Use<'c>)> {
        let command = commands.get(at)?;
        if let Some((Source::Descriptor(fd), language)) = self.runs(&command.words) {
            return Some((source(commands, at, fd)?, Use::Runs(language)));
        }
        if let Some(file) = command.copy()? {
            return Some((source(commands, at, 0)?, Use::Saves(file)));
        }
        // `python3 -c "$(cat <<EOF` and `bash <(cat <<EOF`.
        let wanted = match command.opened? {
            Opened::AsText => Source::NextWord,
            Opened::AsFile => Source::Descriptor(0),
        };
        let (found, language) = self.runs(&commands.get(at.checked_sub(1)?)?.words)?;
        (found == wanted).then_some((command.input(0)?, Use::Runs(language)))
    }

    /// Where the command made of `words` finds the program it runs, and the
    /// program's language. The interpreter need not come first: `sudo`, `env`,
    /// `docker exec -i c` and `ssh host` all name it later.
    fn runs(&mut self, words: &[String]) -> Option<(Source, FileType)> {
        match words.split_first() {
            Some((eval, [])) if eval == "eval" => return Some((Source::NextWord, FileType::Shell)),
            Some((dot, file)) if matches!(dot.as_str(), "." | "source") => {
                let fd = file.first().map_or(Some(0), |file| descriptor(file))?;
                return Some((Source::Descriptor(fd), FileType::Shell));
            }
            _ => {}
        }
        // Whether a quoted word may hold a command: `ssh host 'bash -s'`.
        let mut runs_text = false;
        let mut opens_shell = false;
        for (at, word) in words.iter().enumerate().take(MAX_WORDS) {
            let args = &words[at + 1..];
            if let Some(interpreter) = self.interpreter(word) {
                match interpreter.program(args) {
                    Program::At(source) => return Some((source, interpreter.language(args))),
                    // `docker exec python bash`: the first was a container.
                    Program::File(name) if self.interpreter(name).is_some() => {}
                    Program::Argument if interpreter == Interpreter::Shell => runs_text = true,
                    Program::File(_) | Program::Argument => return None,
                }
                continue;
            }
            if runs_text && word.contains(char::is_whitespace) {
                let nested: Vec<_> = word.split_whitespace().map(str::to_owned).collect();
                if let Some(found) = self.runs(&nested) {
                    return Some(found);
                }
            }
            match base_name(word) {
                // Their words are text or files, whatever they spell.
                "grep" | "egrep" | "fgrep" | "rg" | "awk" | "echo" | "printf" | "cat" | "tee"
                | "sed" | "envsubst" => return None,
                name @ ("ssh" | "su" | "sudo" | "chroot" | "arch-chroot") => {
                    runs_text = true;
                    opens_shell |= only_opens_shell(name, args);
                }
                _ => {}
            }
        }
        opens_shell.then_some((Source::Descriptor(0), FileType::Shell))
    }

    /// The language of a script saved as `name`: what its first line says, or
    /// else systemd unit structure, or else its extension, or else what runs it.
    fn script_language(&mut self, name: &str, body: &str) -> Option<FileType> {
        let first = body.lines().next().unwrap_or_default().trim_start();
        if let Some(shebang) = first.strip_prefix("#!") {
            return Interpreter::mentioned(shebang).map(|found| found.language(&[]));
        }
        if looks_like_systemd_unit(body) {
            return Some(FileType::SystemdService);
        }
        let extension = base_name(name)
            .rsplit_once('.')
            .map(|(_, extension)| extension);
        let interpreter = match extension {
            Some("py" | "pyw") => Interpreter::Python,
            Some("rb") => Interpreter::Ruby,
            Some("pl" | "pm") => Interpreter::Perl,
            Some("js" | "mjs" | "cjs") => Interpreter::JavaScript,
            Some("php") => Interpreter::Php,
            Some("lua") => Interpreter::Lua,
            Some("sh" | "bash" | "zsh") => Interpreter::Shell,
            Some("ps1") => Interpreter::PowerShell,
            _ => *self
                .run_files
                .get_or_insert_with(|| files_run(self.text))
                .get(name)?,
        };
        Some(interpreter.language(&[]))
    }

    /// The interpreter `word` names, itself or through a variable.
    fn interpreter(&mut self, word: &str) -> Option<Interpreter> {
        if let Some(found) = Interpreter::named(word) {
            return Some(found);
        }
        if word.starts_with("$(") || word.starts_with('`') {
            return Interpreter::mentioned(word);
        }
        let (before, name) = word.split_once('$')?;
        if !before.is_empty() {
            // `python${VERSION}`
            return Interpreter::named(before);
        }
        let name = name.strip_prefix('{').unwrap_or(name);
        let end = name
            .find(|c: char| c != '_' && !c.is_ascii_alphanumeric())
            .unwrap_or(name.len());
        let (name, rest) = name.split_at(end);
        // `${PYTHON:-python3}` says what it is when nothing sets it.
        let default = rest.strip_prefix(":-").or_else(|| rest.strip_prefix('-'));
        if let Some(found) = default.and_then(Interpreter::mentioned) {
            return Some(found);
        }
        if default.is_none() && !matches!(rest, "" | "}") {
            return None;
        }
        self.variables
            .get_or_insert_with(|| assigned_interpreters(self.text))
            .get(name)
            .copied()
    }
}

/// What becomes of a heredoc.
enum Use<'c> {
    Runs(FileType),
    /// Written to the named file.
    Saves(&'c str),
}

/// What descriptor `fd` of the command at `at` reads, followed up the pipeline
/// through commands that pass their input on.
fn source(commands: &[Command], at: usize, fd: u32) -> Option<&Input> {
    let own = commands.get(at)?.input(fd);
    if own.is_some() || fd != 0 {
        return own;
    }
    let upstream = commands[..at].iter().rev().take(MAX_PIPELINE);
    upstream
        .take_while(|command| command.piped && command.copy().is_some())
        .find_map(|command| command.input(0))
}

/// Whether `name`, a command that runs others, is given nothing to run and so
/// starts a shell that reads its commands from standard input.
fn only_opens_shell(name: &str, args: &[String]) -> bool {
    match name {
        "su" => !args
            .iter()
            .any(|arg| arg == "-c" || arg.starts_with("--command")),
        "sudo" => args
            .last()
            .is_some_and(|arg| matches!(arg.as_str(), "-i" | "-s")),
        _ => {
            // Just the host, or just the new root.
            let mut args = args.iter();
            let mut operands = 0;
            while let Some(arg) = args.next() {
                match arg.strip_prefix('-') {
                    Some(flag) if name == "ssh" && flag.len() == 1 => {
                        if "BbcDEeFIiJLlmOopQRSWw".contains(flag) {
                            args.next();
                        }
                    }
                    Some(_) => {}
                    None => operands += 1,
                }
            }
            operands == 1
        }
    }
}

/// Every variable in `text` set to something that names an interpreter:
/// `PY=python3`, `for PY in python3 python`.
fn assigned_interpreters(text: &str) -> FxHashMap<&str, Interpreter> {
    let Some(assignment) =
        static_regex!(r"(?m)(?:^|[\s;&|({])([A-Za-z_][A-Za-z0-9_]*)(?:=|[ \t]+in[ \t])")
    else {
        return FxHashMap::default();
    };
    assignment
        .captures_iter(text)
        .filter_map(|found| {
            let value = text.get(found.get(0)?.end()..)?;
            let value = &value[..value.floor_char_boundary(MAX_VALUE)];
            let value = value.split(['\n', ';']).next()?;
            Some((found.get(1)?.as_str(), Interpreter::mentioned(value)?))
        })
        .collect()
}

/// Every file in `text` that follows an interpreter's name and options.
fn files_run(text: &str) -> FxHashMap<&str, Interpreter> {
    let mut files = FxHashMap::default();
    for line in text.lines() {
        let mut interpreter = None;
        for word in line.split(|c: char| c.is_whitespace() || "\"';&|()<>`".contains(c)) {
            if let Some(found) = Interpreter::named(word) {
                interpreter = Some(found);
            } else if !word.is_empty()
                && !word.starts_with('-')
                && let Some(interpreter) = interpreter.take()
            {
                files.insert(word, interpreter);
            }
        }
    }
    files
}

/// Where the command line starting at `start` ends: the first newline that no
/// backslash continues.
fn logical_line_end(text: &str, start: usize) -> usize {
    let mut at = start;
    while let Some(newline) = text[at..].find('\n').map(|i| at + i) {
        let line = text[at..newline].trim_end_matches('\r');
        let backslashes = line.len() - line.trim_end_matches('\\').len();
        if backslashes.is_multiple_of(2) {
            return newline;
        }
        at = newline + 1;
    }
    text.len()
}

/// The start of the line after the one holding `at`.
fn line_after(text: &str, at: usize) -> usize {
    text[at..].find('\n').map_or(text.len(), |i| at + i + 1)
}

/// The file a command name or path ends in.
fn base_name(word: &str) -> &str {
    word.rsplit(['/', '\\']).next().unwrap_or(word)
}

/// Whether a saved heredoc body is a Linux systemd unit (`.service`, `.timer`,
/// `.socket`, `.path`).
fn looks_like_systemd_unit(body: &str) -> bool {
    let Some(first) = body
        .lines()
        .map(str::trim_start)
        .find(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with(';'))
    else {
        return false;
    };
    let has_header = first.starts_with("[Unit]")
        || first.starts_with("[Service]")
        || first.starts_with("[Timer]")
        || first.starts_with("[Socket]")
        || first.starts_with("[Path]");
    if !has_header {
        return false;
    }
    (body.contains("[Service]") && (body.contains("ExecStart=") || body.contains("ExecStartPre=")))
        || (body.contains("[Timer]")
            && (body.contains("OnCalendar=")
                || body.contains("OnBootSec=")
                || body.contains("OnUnitActiveSec=")))
        || (body.contains("[Socket]")
            && (body.contains("ListenStream=") || body.contains("ListenDatagram=")))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Interpreter {
    Python,
    /// `uv run -`, which reads Python.
    Uv,
    Ruby,
    Perl,
    /// Node, Deno and Bun.
    JavaScript,
    Php,
    Lua,
    Osascript,
    Shell,
    PowerShell,
}

/// Where a program's source comes from, when the command does not hold it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    Descriptor(u32),
    /// The command ends where its program belongs: `python3 -c`.
    NextWord,
}

/// Where an interpreter finds its program.
enum Program<'a> {
    At(Source),
    File(&'a str),
    /// On the command line, as with `-c`; anything it is sent is only data.
    Argument,
}

/// The options of an interpreter that change what the words after them mean.
/// Short ones bundle, as `getopt` reads them: `-euo pipefail`, `-Werror`, `-Ic`.
struct Options {
    /// The program is this option's value.
    program: &'static str,
    /// Takes the rest of its word, or else the next word.
    value: &'static str,
    /// Takes only the rest of its word.
    attached: &'static str,
    /// Long options that take the next word.
    long: &'static [&'static str],
}

impl Interpreter {
    /// The interpreter a command name runs: `/usr/bin/python3.11`, `perl`.
    fn named(command: &str) -> Option<Self> {
        let name = base_name(command);
        // Longer names are none of these; nor are an assignment, an option
        // with a value, or a URL.
        if name.len() > 24 || command.contains('=') || command.contains("://") {
            return None;
        }
        // Windows and macOS find `Python.exe` and `PERL` too.
        let name = name.to_ascii_lowercase();
        let name = name.strip_suffix(".exe").unwrap_or(&name);
        Some(match name {
            "uv" => Self::Uv,
            "node" | "nodejs" | "deno" | "bun" => Self::JavaScript,
            "osascript" => Self::Osascript,
            "sh" | "bash" | "zsh" | "dash" | "ash" | "ksh" | "mksh" | "rbash" => Self::Shell,
            "pwsh" | "powershell" => Self::PowerShell,
            // These ship under a version. `node1` is likelier to be a host.
            _ => match name.trim_end_matches(|c: char| c == '.' || c.is_ascii_digit()) {
                "python" | "pypy" => Self::Python,
                "ruby" | "jruby" => Self::Ruby,
                "perl" => Self::Perl,
                "php" => Self::Php,
                "lua" | "luajit" => Self::Lua,
                _ => return None,
            },
        })
    }

    /// The first interpreter named anywhere in `text`, such as
    /// `$(command -v python3 || true)`.
    fn mentioned(text: &str) -> Option<Self> {
        text.split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '.' | '_' | '/' | '-'))
            .find_map(Self::named)
    }

    fn language(self, args: &[String]) -> FileType {
        match self {
            Self::Python | Self::Uv => FileType::Python,
            Self::Ruby => FileType::Ruby,
            Self::Perl => FileType::Perl,
            Self::JavaScript => FileType::JavaScript,
            Self::Php => FileType::Php,
            Self::Lua => FileType::Lua,
            Self::Shell => FileType::Shell,
            Self::PowerShell => FileType::PowerShell,
            Self::Osascript if args.iter().any(|a| a.eq_ignore_ascii_case("javascript")) => {
                FileType::JavaScript
            }
            Self::Osascript => FileType::AppleScript,
        }
    }

    const fn options(self) -> Options {
        let (program, value, attached, long): (_, _, _, &[&str]) = match self {
            Self::Python => ("cm", "WX", "", &[]),
            Self::Uv => (
                "m",
                "p",
                "",
                &[
                    "--with",
                    "--with-requirements",
                    "--python",
                    "--extra",
                    "--group",
                    "--index-url",
                    "--project",
                    "--directory",
                ],
            ),
            Self::Ruby => ("e", "rICE", "WKTxiF0l", &[]),
            Self::Perl => ("eE", "I", "MmiCdDFx0lV", &[]),
            Self::JavaScript => (
                "ep",
                "rC",
                "",
                &[
                    "--require",
                    "--import",
                    "--loader",
                    "--input-type",
                    "--env-file",
                ],
            ),
            Self::Php => ("rBRFfS", "dcz", "", &[]),
            Self::Lua => ("e", "l", "", &[]),
            Self::Osascript => ("e", "ls", "", &[]),
            Self::Shell => ("c", "oO", "", &["--rcfile", "--init-file"]),
            // Its options are whole words; see `powershell_option`.
            Self::PowerShell => ("", "", "", &[]),
        };
        Options {
            program,
            value,
            attached,
            long,
        }
    }

    /// Where this interpreter, given `args`, finds the program it runs.
    fn program(self, args: &[String]) -> Program<'_> {
        const STDIN: Program<'_> = Program::At(Source::Descriptor(0));
        let options = self.options();
        let mut args = args.iter().map(String::as_str);
        while let Some(arg) = args.next() {
            if let Some(fd) = descriptor(arg) {
                return Program::At(Source::Descriptor(fd));
            }
            let short = arg
                .strip_prefix('-')
                .or_else(|| arg.strip_prefix('+').filter(|_| self == Self::Shell));
            let Some(short) = short else {
                // `deno run -`, `uv run -`.
                if matches!(self, Self::JavaScript | Self::Uv) && arg == "run" {
                    continue;
                }
                return Program::File(arg);
            };
            // Whether the option takes the program, or some other value.
            let (takes_program, takes_value) = if self == Self::PowerShell {
                powershell_option(short)
            } else if short.starts_with('-') {
                (
                    matches!(arg, "--eval" | "--print"),
                    options.long.contains(&arg),
                )
            } else if self == Self::Shell && short.contains('s') && !short.contains('c') {
                // `bash -s -- args`: everything after is the script's own.
                return STDIN;
            } else {
                options.short(short)
            };
            if takes_program {
                // `pwsh -Command -` and `php -f /dev/stdin` name one too.
                return match args.next().map(descriptor) {
                    Some(Some(fd)) => Program::At(Source::Descriptor(fd)),
                    Some(None) => Program::Argument,
                    None => Program::At(Source::NextWord),
                };
            }
            if takes_value {
                args.next();
            }
        }
        STDIN
    }
}

impl Options {
    /// Whether a bundle of short options ends in one that takes the program,
    /// and whether it ends in one that takes some other value.
    fn short(&self, letters: &str) -> (bool, bool) {
        for (at, letter) in letters.char_indices() {
            if self.program.contains(letter) {
                return (true, false);
            }
            if self.attached.contains(letter) {
                return (false, false);
            }
            if self.value.contains(letter) {
                return (false, at + letter.len_utf8() == letters.len());
            }
        }
        (false, false)
    }
}

/// Whether the PowerShell option `name` takes the program, and whether it takes
/// some other value. Any unambiguous prefix of an option's name will do.
fn powershell_option(name: &str) -> (bool, bool) {
    let name = name.to_ascii_lowercase();
    let is = |full: &str, least: usize| name.len() >= least && full.starts_with(name.as_str());
    let program = is("command", 1) || is("file", 1) || is("encodedcommand", 1) || name == "ec";
    let value = is("executionpolicy", 2)
        || is("windowstyle", 1)
        || is("inputformat", 3)
        || is("outputformat", 1)
        || is("version", 1)
        || is("workingdirectory", 2)
        || matches!(name.as_str(), "ep" | "wd");
    (program, value && !program)
}

/// The descriptor an operand names, `-` being standard input.
fn descriptor(operand: &str) -> Option<u32> {
    match operand {
        "-" | "/dev/stdin" => Some(0),
        _ => operand
            .strip_prefix("/dev/fd/")
            .or_else(|| operand.strip_prefix("/proc/self/fd/"))?
            .parse()
            .ok(),
    }
}

/// What a redirection connects to a descriptor.
#[derive(Debug, PartialEq, Eq)]
enum Input {
    /// The nth heredoc of the line.
    Heredoc(usize),
    /// A quoted here-string: where its text lies.
    Text(Range<usize>),
    /// A file, another descriptor, or a here-string known only at run time.
    Other,
}

/// How the command before uses the output of one inside a substitution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Opened {
    /// `$(...)`
    AsText,
    /// `<(...)`
    AsFile,
}

#[derive(Debug, Default)]
struct Command {
    /// The words with quotes removed; redirections are not words.
    words: Vec<String>,
    inputs: Vec<(u32, Input)>,
    /// The file its output goes to.
    output: Option<String>,
    /// Whether its output is the next command's input.
    piped: bool,
    opened: Option<Opened>,
}

impl Command {
    /// What descriptor `fd` reads: the last redirection wins.
    fn input(&self, fd: u32) -> Option<&Input> {
        let last = self.inputs.iter().rev().find(|(n, _)| *n == fd);
        last.map(|(_, input)| input)
    }

    /// For a command that passes its input on, as good as unchanged: the file
    /// it saves that in, if any.
    fn copy(&self) -> Option<Option<&str>> {
        let mut words = self.words.iter().take(MAX_WORDS);
        let name = words.find_map(|word| match base_name(word) {
            name @ ("cat" | "tee" | "sed" | "envsubst") => Some(name),
            _ => None,
        })?;
        let mut args = words.map(String::as_str);
        match name {
            // Given files, it reads those instead.
            "cat"
                if self
                    .words
                    .last()
                    .is_some_and(|w| base_name(w) != "cat" && w != "-") =>
            {
                None
            }
            "tee" => Some(args.find(|arg| !arg.starts_with('-'))),
            _ => Some(self.output.as_deref()),
        }
    }
}

#[derive(Debug)]
struct Heredoc {
    delimiter: String,
    /// `<<-`: tabs before the delimiter are ignored.
    strip_tabs: bool,
}

impl Heredoc {
    /// The body starting at `start`, and where the line after its delimiter
    /// begins. A shell runs an unfinished heredoc to the end of the file.
    fn body(&self, text: &str, start: usize) -> (Range<usize>, Option<usize>) {
        let mut at = start;
        while at < text.len() {
            let next = line_after(text, at);
            let line = text[at..next].trim_end_matches('\n');
            let line = line.strip_suffix('\r').unwrap_or(line);
            let line = if self.strip_tabs {
                line.trim_start_matches('\t')
            } else {
                line
            };
            if line == self.delimiter {
                return (start..at, Some(next));
            }
            at = next;
        }
        (start..text.len(), None)
    }
}

/// One command line, read into commands and the heredocs they are given.
struct Parser<'a> {
    text: &'a str,
    at: usize,
    end: usize,
    commands: Vec<Command>,
    heredocs: Vec<Heredoc>,
    /// The quote left open where the line ends.
    open_quote: Option<char>,
}

impl<'a> Parser<'a> {
    fn parse(text: &'a str, line: Range<usize>) -> Self {
        let mut parser = Parser {
            text,
            at: line.start,
            end: line.end,
            commands: vec![Command::default()],
            heredocs: Vec::new(),
            open_quote: None,
        };
        parser.run();
        parser
    }

    fn rest(&self) -> &'a str {
        self.text.get(self.at..self.end).unwrap_or_default()
    }

    /// End the current command, unless it is still empty: `| (python3 -)`.
    fn next_command(&mut self, piped: bool, opened: Option<Opened>) {
        if let Some(command) = self.commands.last_mut() {
            if command.words.is_empty() && command.inputs.is_empty() && opened.is_none() {
                return;
            }
            command.piped = piped;
        }
        self.commands.push(Command {
            opened,
            ..Command::default()
        });
    }

    fn run(&mut self) {
        while self.at < self.end {
            let rest = self.rest();
            let bytes = rest.as_bytes();
            let next = bytes.get(1).copied();
            match bytes[0] {
                b' ' | b'\t' | b'\r' | b'\n' => self.at += 1,
                b'#' => return,
                b'|' => {
                    self.at += if matches!(next, Some(b'|' | b'&')) {
                        2
                    } else {
                        1
                    };
                    self.next_command(next != Some(b'|'), None);
                }
                b'&' if next == Some(b'>') => {
                    self.at += 1;
                    self.redirection(None);
                }
                b'(' if next == Some(b'(') => {
                    // `((1 << n))`: a shift, not a heredoc.
                    self.at += self.near().find("))").map_or(1, |i| i + 2);
                    self.next_command(false, None);
                }
                b'&' | b';' | b'(' | b')' => {
                    self.at += 1;
                    self.next_command(false, None);
                }
                b'<' | b'>' => self.redirection(None),
                _ => self.argument(),
            }
        }
    }

    /// Read a word of the current command, or the descriptor of a redirection.
    fn argument(&mut self) {
        let start = self.at;
        let word = self.word();
        if self.at == start {
            // A substitution this line leaves open.
            self.at += if self.rest().starts_with('`') {
                1
            } else {
                "$(".len()
            };
            self.next_command(false, Some(Opened::AsText));
        } else if let Ok(fd) = self.text[start..self.at].parse()
            && self.rest().starts_with(['<', '>'])
        {
            self.redirection(Some(fd));
        } else if !word.is_empty()
            && let Some(command) = self.commands.last_mut()
        {
            command.words.push(word);
        }
    }

    /// Read the redirection at the cursor, of `fd` or the operator's default.
    fn redirection(&mut self, fd: Option<u32>) {
        let rest = self.rest();
        if rest.starts_with("<(") || rest.starts_with(">(") {
            self.at += 2;
            let opened = rest.starts_with('<').then_some(Opened::AsFile);
            self.next_command(false, opened);
            return;
        }
        let input = if rest.starts_with("<<<") {
            self.at += 3;
            self.skip_blanks();
            self.here_string()
        } else if rest.starts_with("<<") {
            self.at += 2;
            let strip_tabs = self.rest().starts_with('-');
            self.at += usize::from(strip_tabs);
            self.skip_blanks();
            let start = self.at;
            let delimiter = self.word();
            if self.at == start {
                return;
            }
            self.heredocs.push(Heredoc {
                delimiter,
                strip_tabs,
            });
            Input::Heredoc(self.heredocs.len() - 1)
        } else {
            self.at += rest.len() - rest.trim_start_matches(['<', '>', '&', '|']).len();
            self.skip_blanks();
            let file = self.word();
            if rest.starts_with('>') {
                if let Some(command) = self.commands.last_mut()
                    && matches!(fd, None | Some(1))
                {
                    command.output = Some(file);
                }
                return;
            }
            Input::Other
        };
        if let Some(command) = self.commands.last_mut() {
            command.inputs.push((fd.unwrap_or(0), input));
        }
    }

    fn skip_blanks(&mut self) {
        let rest = self.rest();
        self.at += rest.len() - rest.trim_start_matches([' ', '\t']).len();
    }

    /// The text of the here-string at the cursor. It may run past this line.
    fn here_string(&mut self) -> Input {
        let rest = self.rest();
        let quoted = rest.strip_prefix('$').unwrap_or(rest);
        let Some(quote) = quoted.chars().next().filter(|c| matches!(c, '\'' | '"')) else {
            self.word();
            return Input::Other;
        };
        let open = self.at + (rest.len() - quoted.len()) + 1;
        // `$'...'` is spelled with escapes: what it says is not in the script.
        let text = &self.text[open..];
        let is_escaped = rest.starts_with("$'")
            && text
                .split('\'')
                .next()
                .is_some_and(|text| text.contains('\\'));
        let Some(length) = closing_quote(text, quote).filter(|_| !is_escaped) else {
            self.at = self.end;
            return Input::Other;
        };
        self.at = open + length + 1;
        if self.at > self.end {
            self.end = logical_line_end(self.text, self.at);
        }
        Input::Text(open..open + length)
    }

    /// Read a word, without its quotes. Reads nothing at an operator, or at a
    /// substitution whose commands are to be read on their own.
    fn word(&mut self) -> String {
        let mut word = String::new();
        while let Some(c) = self.rest().chars().next() {
            let rest = self.rest();
            match c {
                ' ' | '\t' | '\r' | '\n' | '|' | '&' | ';' | '(' | ')' | '<' | '>' => break,
                '\\' => self.escape(&mut word),
                '\'' => {
                    let quoted = &rest[1..];
                    if let Some(length) = quoted.find('\'') {
                        word.push_str(&quoted[..length]);
                        self.at += length + 2;
                    } else {
                        word.push_str(quoted);
                        self.at = self.end;
                        self.open_quote = Some('\'');
                    }
                }
                '"' => {
                    self.at += 1;
                    if !self.double_quoted(&mut word) {
                        break;
                    }
                }
                // `$'...'` and `$"..."`.
                '$' if rest[1..].starts_with(['\'', '"']) => self.at += 1,
                '$' | '`' => {
                    if !self.expansion(&mut word) {
                        break;
                    }
                }
                _ => {
                    word.push(c);
                    self.at += c.len_utf8();
                }
            }
        }
        word
    }

    /// Read to the closing quote. False when a substitution comes first whose
    /// commands are to be read on their own.
    fn double_quoted(&mut self, word: &mut String) -> bool {
        while let Some(c) = self.rest().chars().next() {
            match c {
                '"' => {
                    self.at += 1;
                    return true;
                }
                '\\' => self.escape(word),
                '$' | '`' => {
                    if !self.expansion(word) {
                        return false;
                    }
                }
                _ => {
                    word.push(c);
                    self.at += c.len_utf8();
                }
            }
        }
        self.open_quote = Some('"');
        true
    }

    /// Read a backslash and what it escapes; a continued line leaves nothing.
    fn escape(&mut self, word: &mut String) {
        self.at += 1;
        let escaped = self.rest();
        if let Some(newline) = ["\n", "\r\n"].iter().find(|n| escaped.starts_with(**n)) {
            self.at += newline.len();
        } else if let Some(c) = escaped.chars().next() {
            word.push(c);
            self.at += c.len_utf8();
        }
    }

    /// Read the expansion at the cursor into `word`, as written. False, having
    /// read nothing, for a command substitution that does not end on this line:
    /// the commands inside it are what matter.
    fn expansion(&mut self, word: &mut String) -> bool {
        let near = self.near();
        // `$((1 << 3))` closes as any other brackets do.
        let (length, runs_commands) = if near.starts_with("$(") {
            (nested(near, b'(', b')'), true)
        } else if near.starts_with("${") {
            (nested(near, b'{', b'}'), false)
        } else if let Some(quoted) = near.strip_prefix('`') {
            (quoted.find('`').map(|i| i + 2), true)
        } else {
            (None, false)
        };
        if runs_commands && length.is_none() {
            return false;
        }
        // Anything else that does not end is only text.
        let length = length.unwrap_or(1);
        word.push_str(&near[..length]);
        self.at += length;
        true
    }

    /// The text at the cursor, as far as the end of an expansion is looked for.
    fn near(&self) -> &'a str {
        let rest = self.rest();
        &rest[..rest.floor_char_boundary(MAX_EXPANSION)]
    }
}

/// The length of `text` through the bracket that closes its first `open`,
/// quotes respected.
fn nested(text: &str, open: u8, close: u8) -> Option<usize> {
    let mut depth = 0_usize;
    let mut quote = None;
    let mut bytes = text.bytes().enumerate();
    while let Some((at, byte)) = bytes.next() {
        if byte == b'\\' && quote != Some(b'\'') {
            bytes.next();
        } else if quote.is_some() {
            if quote == Some(byte) {
                quote = None;
            }
        } else if matches!(byte, b'\'' | b'"') {
            quote = Some(byte);
        } else if byte == open {
            depth += 1;
        } else if byte == close {
            depth = depth.checked_sub(1)?;
            if depth == 0 {
                return Some(at + 1);
            }
        }
    }
    None
}

#[cfg(test)]
#[path = "heredoc_tests.rs"]
mod tests;
