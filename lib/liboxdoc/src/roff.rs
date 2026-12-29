//! The roff layer (MAN.md §3.1, stage 1): reads input lines, runs roff requests (strings,
//! registers, macro definitions, conditionals, ignore blocks, includes), expands escapes, and
//! hands each resulting line to a language parser as a [`Line`].
//!
//! Escapes are decoded into text: special characters become their Unicode form (renderers map
//! back to ASCII when they must), and escapes with no character of their own become the private
//! markers in [`mark`], which only renderers interpret.

use std::collections::HashMap;

use crate::chars;
use crate::diag::{Diagnostics, Level};

/// Private-use characters standing for escapes that aren't text.
pub mod mark {
    /// `\&`: a zero-width character. It stops a word from being a delimiter or a macro name, and
    /// stops a line-ending period from ending a sentence.
    pub const ZERO: char = '\u{E000}';
    /// `\c` at the end of a text line: the next line continues this one without a space.
    pub const CONT: char = '\u{E001}';
    /// `\ `, `\~`, `\0`: a space that neither breaks nor stretches.
    pub const NBSP: char = '\u{E002}';
    /// `\-`: a minus sign (`-` in ASCII, and in UTF-8 too, as mandoc renders it).
    pub const MINUS: char = '\u{E003}';
    /// `\(hy`-style hyphen from `\%`-free text is plain `-`; this is `\e` (a printable backslash).
    pub const BACKSLASH: char = '\u{E004}';
    /// One column of leftward motion (`\h` with a negative distance).
    pub const BACK: char = '\u{E005}';
    /// Brackets the character a `\l` of zero or negative length draws: it runs from where the
    /// output line starts to the right margin, which only the formatter knows.
    pub const RULE: char = '\u{E006}';
    /// `\%`: in troff, the word doesn't break at its hyphens; mandoc (and so this formatter)
    /// ignores it.
    pub const NOHYPH: char = '\u{E007}';
    /// `\:`: the line may break here, with no hyphen.
    pub const BREAK: char = '\u{E008}';
    /// Brackets what a `\l` of a given length draws, and a `\h` motion: text on a terminal,
    /// nothing in HTML.
    pub const LINE: char = '\u{E009}';
    /// Font changes: `\fR`, `\fB`, `\fI`, `\f(BI`, `\fC`..., and `\fP` (previous).
    pub const FONT_R: char = '\u{E010}';
    pub const FONT_B: char = '\u{E011}';
    pub const FONT_I: char = '\u{E012}';
    pub const FONT_BI: char = '\u{E013}';
    pub const FONT_CW: char = '\u{E014}';
    /// Constant-width bold and italic (`\f(CB`, `\f(CI`).
    pub const FONT_CB: char = '\u{E015}';
    pub const FONT_CI: char = '\u{E016}';
    pub const FONT_P: char = '\u{E01F}';

    pub fn is_font(c: char) -> bool {
        ('\u{E010}'..='\u{E01F}').contains(&c)
    }
}

/// A line after roff processing.
#[derive(Clone, Debug, PartialEq)]
pub enum Line {
    /// A macro or request the language parser handles: its name and arguments, with quotes
    /// removed and escapes decoded.
    /// `col` is the 1-based column of the name, and `raw` the rest of the line as typed (for
    /// diagnostics).
    Macro { name: String, args: Vec<String>, line: usize, col: usize, raw: String, no_break: bool, trailing: Option<(usize, usize)> },
    /// A text line, escapes decoded; `raw` is the line as typed, which diagnostics look at.
    /// `last` marks the input's last line, whose too-long column mandoc reports one further.
    Text { text: String, raw: String, line: usize, last: bool },
    /// An empty line: a paragraph break in both languages.
    Blank { line: usize },
    /// A table (`.TS` ... `.TE`).
    Table(Box<crate::tbl::Table>),
    /// An equation, `.EQ` ... `.EN` or between `delim` delimiters in a line. `nospace_before`:
    /// it attaches to what came before; `nospace_after`: what follows attaches to it.
    Eqn { eqn: Box<crate::eqn::Eqn>, nospace_before: bool, nospace_after: bool },
}

/// A condition being skipped or taken, for `.if`/`.ie`/`.el` with a `\{` ... `\}` body.
struct Cond {
    /// Whether lines in this body are processed.
    active: bool,
}

pub struct Roff<'a> {
    strings: HashMap<String, String>,
    registers: HashMap<String, i64>,
    macros: HashMap<String, Vec<String>>,
    /// The `.ie` result the next `.el` inverts.
    last_ie: Vec<bool>,
    /// Open `\{` bodies.
    conds: Vec<Cond>,
    /// An open `.de`/`.am`: (name, end marker, lines).
    defining: Option<(String, String, Vec<String>)>,
    /// An open `.ig`: its end marker.
    ignoring: Option<String>,
    /// `.tr` translations.
    translate: HashMap<char, char>,
    cc: char,
    /// The escape character; `None` after `.eo`.
    ec: Option<char>,
    /// Arguments of the macro being expanded, innermost last, for `\$n`.
    frames: Vec<Vec<String>>,
    diag: &'a mut Diagnostics,
    /// Reads a `.so` include by its path, relative to the manual tree root.
    include: Option<&'a dyn Fn(&str) -> Option<String>>,
    /// The next line is a new input line, whose own checks (trailing whitespace) are due; a
    /// conditional's body, processed as a line of its own, is not.
    check_line: Option<(usize, usize)>,
    /// The number of input lines.
    total_lines: usize,
    /// An open table: where it started, and its lines so far.
    table: Option<(usize, Vec<(usize, String)>)>,
    /// An open equation: where it started, and its lines so far.
    equation: Option<(usize, Vec<String>)>,
    /// Definitions and delimiters, which last from one equation to the next.
    eqn_state: crate::eqn::State,
    /// An input trap (`.it`): text lines to go, and the macro to call then (empty for a break).
    trap: Option<(usize, String)>,
    /// The page's language once its first `.Dd` (`true`, mdoc) or `.TH` has been seen.
    language: Option<bool>,
    /// `an-margin` values saved by man(7)'s `.RS`, for `.RE` to restore.
    rs_saved: Vec<Option<i64>>,
    out: Vec<Line>,
}

/// man(7)'s macros, which a page can't redefine. (`.MR` is newer than mandoc 1.14.6, so a
/// page's own definition, as groff's pages carry for older formatters, is used.)
pub const MAN_MACROS: &[&str] = &[
    "TH", "SH", "SS", "TP", "TQ", "LP", "PP", "P", "IP", "HP", "SM", "SB", "BI", "IB", "BR", "RB", "R", "B", "I", "IR", "RI", "RE", "RS", "DT", "UC", "PD", "AT", "SY", "YS", "OP", "EX", "EE", "UR", "UE", "MT", "ME",
];

/// mdoc(7)'s macros, which a page can't redefine.
pub const MDOC_MACROS: &[&str] = &[
    "Dd", "Dt", "Os", "Sh", "Ss", "Pp", "D1", "Dl", "Bd", "Ed", "Bl", "El", "It", "Ad", "An", "Ap", "Ar", "Cd", "Cm", "Dv", "Er", "Ev", "Ex", "Fa", "Fd", "Fl", "Fn", "Ft", "Ic", "In", "Li", "Nd", "Nm", "Op", "Ot", "Pa", "Rv", "St", "Va", "Vt", "Xr", "%A", "%B", "%D", "%I", "%J", "%N", "%O", "%P", "%R", "%T", "%V", "Ac", "Ao", "Aq", "At", "Bc", "Bf", "Bo", "Bq", "Bsx", "Bx", "Db", "Dc", "Do", "Dq", "Ec", "Ef", "Em", "Eo", "Fx", "Ms", "No", "Ns", "Nx", "Ox", "Pc", "Pf", "Po", "Pq", "Qc", "Ql", "Qo", "Qq", "Re", "Rs", "Sc", "So", "Sq", "Sm", "Sx", "Sy", "Tn", "Ux", "Xc", "Xo", "Fo", "Fc", "Oo", "Oc", "Bk", "Ek", "Bt", "Hf", "Fr", "Ud", "Lb", "Lp", "Lk", "Mt", "Brq", "Bro", "Brc", "%C", "Es", "En", "Dx", "%Q", "%U", "Ta",
];

/// Decoded text with its markers resolved to the characters they print (`\-` as `-`, `\ ` as a
/// space), for diagnostics.
pub fn plain_text(s: &str) -> String {
    s.chars()
        .filter_map(|c| match c {
            mark::MINUS => Some('-'),
            mark::NBSP => Some(' '),
            mark::BACKSLASH => Some('\\'),
            c if is_marker(c) => None,
            c => Some(c),
        })
        .collect()
}

/// The byte position of `c` in `s` where no escape character comes right before it.
fn find_unescaped(s: &str, c: char, ec: Option<char>) -> Option<usize> {
    let mut escaped = false;
    for (i, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if Some(ch) == ec {
            escaped = true;
        } else if ch == c {
            return Some(i);
        }
    }
    None
}

/// A `.\"` comment line.
fn is_comment_line(s: &str, cc: char, ec: Option<char>) -> bool {
    let Some(ec) = ec else { return false };
    s.strip_prefix([cc, '\'']).is_some_and(|r| r.trim_start_matches([' ', '\t']).starts_with(&format!("{ec}\"")))
}

/// Macro expansion depth limit, so a recursive `.de` can't hang.
const MAX_DEPTH: usize = 64;

impl<'a> Roff<'a> {
    pub fn new(diag: &'a mut Diagnostics) -> Roff<'a> {
        let mut strings = HashMap::new();
        // The predefined strings, exactly mandoc's set (found by probing every one- and
        // two-letter name).
        for (k, v) in [("Ai", "ANSI"), ("Am", "&"), ("Ba", "|"), ("Ge", "\u{2265}"), ("Gt", ">"), ("If", "infinity"), ("Le", "\u{2264}"), ("Lq", "\u{201C}"), ("Lt", "<"), ("Na", "NaN"), ("Ne", "\u{2260}"), ("Pi", "pi"), ("Pm", "\u{00B1}"), ("Px", "POSIX"), ("R", "\u{00AE}"), ("Rq", "\u{201D}"), ("Tm", "(Tm)"), ("aa", "\u{00B4}"), ("ga", "`"), ("lp", "("), ("lq", "\u{201C}"), ("q", "\""), ("rp", ")"), ("rq", "\u{201D}"), ("ua", "\u{2191}"), ("va", "\u{2195}")] {
            strings.insert(k.to_string(), v.to_string());
        }
        Roff {
            strings,
            registers: HashMap::new(),
            macros: HashMap::new(),
            last_ie: Vec::new(),
            conds: Vec::new(),
            defining: None,
            ignoring: None,
            translate: HashMap::new(),
            cc: '.',
            ec: Some('\\'),
            frames: Vec::new(),
            diag,
            include: None,
            rs_saved: Vec::new(),
            language: None,
            check_line: None,
            total_lines: 0,
            table: None,
            equation: None,
            eqn_state: Default::default(),
            trap: None,
            out: Vec::new(),
        }
    }

    pub fn set_include(&mut self, f: &'a dyn Fn(&str) -> Option<String>) {
        self.include = Some(f);
    }

    /// Processes a whole document.
    /// Control characters in an input line, as mandoc treats them: each is reported and
    /// printed as `?`, except a carriage return, which goes. A few mandoc calls unsupported,
    /// the rest bad.
    fn control_chars(&mut self, line: &str, lineno: usize) -> String {
        if !line.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return line.to_string();
        }
        let mut out = String::with_capacity(line.len());
        for (i, c) in line.char_indices() {
            let b = c as u32;
            if !(b < 0x20 && c != '\t' || b == 0x7f) {
                out.push(c);
                continue;
            }
            let hex = format!("0x{b:x}");
            if matches!(b, 1..=3 | 5..=8) {
                self.diag.report(Level::Unsupported, lineno, i + 1, "unsupported control character", &hex);
            } else {
                self.diag.report(Level::Error, lineno, i + 1, "skipping bad character", &hex);
            }
            if c != '\r' {
                out.push('?');
            }
        }
        out
    }

    pub fn run(mut self, input: &str) -> Vec<Line> {
        let input = input.strip_suffix('\n').unwrap_or(input);
        let mut pending = String::new();
        let mut start = 0;
        self.total_lines = input.split('\n').count();
        for (i, line) in input.split('\n').enumerate() {
            // A line ending in an unescaped backslash continues on the next one.
            let line = line.strip_suffix('\r').unwrap_or(line);
            let clean = self.control_chars(line, i + 1);
            let line = clean.as_str();
            let trailing = line.len() - line.trim_end_matches('\\').len();
            if pending.is_empty() {
                start = i + 1;
            }
            if trailing % 2 == 1 && self.ec == Some('\\') {
                pending.push_str(&line[..line.len() - 1]);
                continue;
            }
            pending.push_str(line);
            let l = std::mem::take(&mut pending);
            // (A line of nothing but spaces isn't reported.)
            self.check_line = (l.ends_with([' ', '\t']) && !l.trim().is_empty()).then_some((i + 1, l.len()));
            self.line(&l, start, 0);
        }
        if !pending.is_empty() {
            let l = std::mem::take(&mut pending);
            self.check_line = None;
            self.line(&l, start, 0);
        }
        if self.defining.is_some() {
            self.diag.report(Level::Error, 0, 0, "end of input in macro definition", "");
        }
        self.out
    }

    fn escape_char(&self) -> Option<char> {
        self.ec
    }

    /// One input line, at macro-expansion depth `depth`.
    fn line(&mut self, raw: &str, lineno: usize, depth: usize) {
        let raw = raw.strip_suffix('\r').unwrap_or(raw);

        if let Some(end) = &self.ignoring {
            if is_end_marker(raw, self.cc, end) {
                self.ignoring = None;
            }
            return;
        }
        if let Some((_, end, body)) = &mut self.defining {
            if is_end_marker(raw, self.cc, end) {
                let (name, _, body) = self.defining.take().unwrap();
                self.macros.insert(name, body);
            } else if raw.starts_with(['.', '\'']) && raw[1..].trim_start_matches([' ', '\t']).starts_with("\\\"") {
                // A comment line is gone from the definition.
            } else {
                // Copy mode: `\\` becomes `\`, so `\\$1` in a definition is `\$1` when called.
                body.push(match self.ec {
                    Some(ec) => raw.replace(&format!("{ec}{ec}"), &ec.to_string()),
                    None => raw.to_string(),
                });
            }
            return;
        }

        // Inside a table: its lines as typed, up to `.TE`.
        if self.table.is_some() {
            if raw.trim_end().strip_prefix(self.cc).is_some_and(|r| r.trim() == "TE") {
                let (start, lines) = self.table.take().unwrap();
                let mut d = Diagnostics::new("");
                let mut decode = |s: &str, l: usize| self.expand(s, l);
                let t = crate::tbl::parse(&lines, start, &mut decode, &mut d);
                self.diag.list.extend(d.list);
                self.emit(Line::Table(Box::new(t)));
                return;
            }
            // Control lines: definitions and the page's own macros still take effect,
            // formatting requests are dropped, and the rest go to the table, which ignores them
            // with a message.
            let mut define = false;
            let control = raw.starts_with(self.cc) || raw.starts_with('\'');
            if control {
                let (name, _) = split_name(raw[1..].trim_start_matches([' ', '\t']));
                match name {
                    "ds" | "ds1" | "as" | "as1" | "nr" | "de" | "de1" | "am" | "am1" | "rm" | "rn" | "tr" | "so" => define = true,
                    // A macro defined in the page is expanded; its lines come back here.
                    _ if self.macros.contains_key(name) => define = true,
                    "if" | "ie" | "el" | "ft" | "na" | "ad" | "nf" | "fi" | "nh" | "hy" | "ll" | "ta" | "ti" | "ne" | "hw" | "ps" | "vs" | "ss" | "lg" | "cu" | "ul" | "it" | "itc" | "nop" => return,
                    _ => {}
                }
            }
            if !define {
                // A control line's strings and registers are interpolated, as for any request.
                let line = if control {
                    let body = strip_comment(raw, self.ec).trim_end_matches([' ', '\t']).to_string();
                    self.interpolate(&body, lineno, 0)
                } else {
                    raw.to_string()
                };
                if let Some((_, lines)) = &mut self.table {
                    lines.push((lineno, line));
                }
                return;
            }
        }
        // Inside an equation: its lines as typed, up to `.EN`.
        if self.equation.is_some() {
            if raw.trim_end().strip_prefix(self.cc).is_some_and(|r| r.trim_start_matches([' ', '\t']).split([' ', '\t']).next() == Some("EN")) {
                let (start, lines) = self.equation.take().unwrap();
                self.equation(&lines.join("\n"), start, false, false);
                return;
            }
            if let Some((_, lines)) = &mut self.equation {
                lines.push(raw.to_string());
            }
            return;
        }
        // Inside a false `\{` body: only track nesting.
        if self.conds.last().is_some_and(|c| !c.active) {
            self.skip_conds(raw);
            return;
        }
        // Whitespace in a comment at the end of the line: reported here, as the comment goes.
        if self.ec.is_some_and(|ec| raw.contains(&format!("{ec}\"")) || raw.contains(&format!("{ec}#"))) {
            self.trailing_space_at(0);
        }

        // An equation between the `delim` delimiters: the line is cut around it.
        if let Some((open, close)) = self.eqn_state.delims()
            && self.conds.last().is_none_or(|c| c.active)
            && let Some(i) = find_unescaped(raw, open, self.ec)
            && !is_comment_line(raw, self.cc, self.ec)
        {
            self.inline_equation(raw, i, open, close, lineno, depth);
            return;
        }

        let text = raw;
        // An escaped control character (`\.`) at the start of a line still makes it a control
        // line, as mandoc treats it.
        let escaped_cc = self.ec.is_some_and(|ec| text.starts_with(ec) && text[ec.len_utf8()..].starts_with('.'));
        let is_control = text.starts_with(self.cc) || text.starts_with('\'') || escaped_cc;
        if is_control {
            let no_break = text.starts_with('\'');
            let rest = if escaped_cc { &text[2..] } else { &text[1..] };
            // `.\"` comment line.
            if rest.trim_start().starts_with("\\\"") || rest.trim_start().starts_with("\\#") {
                self.close_conds(raw);
                return;
            }
            let prefix = text.len() - rest.len();
            let rest = strip_comment(rest, self.ec);
            let lead = rest.len() - rest.trim_start_matches([' ', '\t']).len();
            let rest = rest.trim_start_matches([' ', '\t']);
            if rest.is_empty() {
                // A lone control character is ignored.
                return;
            }
            let (mut name, mut argstr) = split_name(rest);
            // An escape ends the name too: `.el\{\`.
            if let Some(p) = self.ec.and_then(|ec| name.find(ec)).filter(|p| *p > 0) {
                argstr = &rest[p..];
                name = &name[..p];
            }
            let name = self.interpolate_name(name);
            if name.is_empty() {
                // Nothing but a closing `\}`.
                self.close_conds(raw);
                return;
            }
            if name == "TS" {
                self.table = Some((lineno, Vec::new()));
                return;
            }
            if name == "EQ" {
                self.equation = Some((lineno, Vec::new()));
                return;
            }
            if self.request(&name, argstr, lineno, depth) {
                // Whitespace after a request isn't reported (a conditional's body, processed as a
                // line of its own, has reported it if it holds text or a macro).
                self.check_line = None;
                // `.if`/`.ie`/`.el` process their own rest of line, closes included.
                if !matches!(name.as_str(), "if" | "ie" | "el") {
                    self.close_conds(raw);
                }
                return;
            }
            // Once the language is known, its own macros can't be redefined: mandoc ignores a
            // page's `.de` of one.
            let builtin = match self.language {
                Some(true) => MDOC_MACROS.contains(&name.as_str()),
                Some(false) => MAN_MACROS.contains(&name.as_str()),
                None => false,
            };
            if let Some(body) = self.macros.get(&name).cloned().filter(|_| !builtin) {
                if depth >= MAX_DEPTH {
                    self.diag.report(Level::Error, lineno, 0, "input stack limit exceeded, infinite loop?", &name);
                    return;
                }
                let args = self.macro_args(argstr, lineno);
                self.check_line = None;
                for l in body {
                    let l = self.substitute_args(&l, &args);
                    self.frames.push(args.clone());
                    self.check_line = l.ends_with([' ', '\t']).then_some((lineno, l.len()));
                    self.line(&l, lineno, depth + 1);
                    self.frames.pop();
                }
                self.close_conds(raw);
                return;
            }
            let args = self.macro_args(argstr, lineno);
            self.close_conds(raw);
            self.track_rs(&name, &args);
            if self.language.is_none() && matches!(name.as_str(), "Dd" | "Dt" | "TH") {
                self.language = Some(name != "TH");
            }
            let col = prefix + lead + 1;
            let raw_rest = rest.to_string();
            // Trailing whitespace on a macro line is the language parser's to report, one column
            // past the end, if it knows the macro.
            let has_args = !argstr.trim().is_empty();
            let trailing = self.check_line.take().map(|(l, len)| (l, len + has_args as usize));
            self.emit(Line::Macro { name, args, line: lineno, col, raw: raw_rest, no_break, trailing });
            return;
        }

        if text.is_empty() {
            self.emit(Line::Blank { line: lineno });
            return;
        }
        let raw_text = text.to_string();
        let mut expanded = self.expand(text, lineno);
        // A line holding only a comment or a `\}` produces nothing.
        if expanded.is_empty() {
            self.close_conds(raw);
            return;
        }
        if !self.translate.is_empty() {
            expanded = expanded.chars().map(|c| *self.translate.get(&c).unwrap_or(&c)).collect();
        }
        self.close_conds(raw);
        self.trailing_space_at(0);
        let last = lineno == self.total_lines && depth == 0;
        self.emit(Line::Text { text: expanded, raw: raw_text, line: lineno, last });
        self.spring_trap(lineno, depth);
    }

    /// Parses an equation's text and emits it.
    fn equation(&mut self, src: &str, lineno: usize, nospace_before: bool, nospace_after: bool) {
        let mut state = std::mem::take(&mut self.eqn_state);
        let mut d = Diagnostics::new("");
        let mut decode = |s: &str| self.expand(s, lineno);
        let eqn = crate::eqn::parse(src, lineno, &mut state, &mut decode, &mut d);
        self.eqn_state = state;
        self.diag.list.extend(d.list);
        self.emit(Line::Eqn { eqn: Box::new(eqn), nospace_before, nospace_after });
    }

    /// A line with an in-line equation opening at byte `i`: the text before it is a line of its
    /// own, then the equation, then the rest, a text line, is processed in turn.
    fn inline_equation(&mut self, raw: &str, i: usize, open: char, close: char, lineno: usize, depth: usize) {
        let before = &raw[..i];
        let rest = &raw[i + open.len_utf8()..];
        let (src, after) = match rest.find(close) {
            Some(j) => (&rest[..j], Some(&rest[j + close.len_utf8()..])),
            None => (rest, None),
        };
        let trimmed = before.trim_end_matches([' ', '\t']);
        let nospace_before = !before.is_empty() && trimmed.len() == before.len();
        let check = self.check_line.take();
        if !trimmed.is_empty() {
            self.line(trimmed, lineno, depth);
        }
        let after = after.filter(|a| !a.is_empty());
        let nospace_after = after.is_some_and(|a| !a.starts_with([' ', '\t']));
        self.equation(src, lineno, nospace_before, nospace_after);
        if let Some(a) = after {
            let a = a.trim_start_matches([' ', '\t']);
            if !a.is_empty() {
                self.check_line = check;
                let ec = self.ec.unwrap_or('\\');
                self.line(&format!("{ec}&{a}"), lineno, depth);
            }
        }
    }

    /// Counts a text line against an input trap (`.it`), calling its macro when it springs.
    fn spring_trap(&mut self, lineno: usize, depth: usize) {
        let Some((n, name)) = self.trap.take() else { return };
        if n > 1 {
            self.trap = Some((n - 1, name));
        } else if name.is_empty() {
            self.emit(Line::Macro { name: "br".into(), args: Vec::new(), line: lineno, col: 2, raw: "br".into(), no_break: false, trailing: None });
        } else if depth < MAX_DEPTH {
            let l = format!("{}{name}", self.cc);
            self.line(&l, lineno, depth + 1);
        }
    }

    /// Reports whitespace at the end of the current input line, if it has some, at its last
    /// column plus `extra`.
    fn trailing_space_at(&mut self, extra: usize) {
        if let Some((line, len)) = self.check_line.take() {
            self.diag.report(Level::Style, line, len + extra, "whitespace at end of input line", "");
        }
    }

    fn emit(&mut self, line: Line) {
        // A text line ending in `\c` keeps the marker; the language parser joins whatever comes
        // next, text or macro, to it without a space.
        self.out.push(line);
    }

    /// Closes one condition body for each `\}` on a line that was processed.
    fn close_conds(&mut self, raw: &str) {
        let Some(ec) = self.ec else { return };
        let closes = raw.matches(&format!("{ec}}}")).count();
        for _ in 0..closes {
            self.conds.pop();
        }
    }

    /// Tracks nesting on a line inside a skipped body: `\{` opens another skipped body, `\}`
    /// closes the innermost.
    fn skip_conds(&mut self, raw: &str) {
        let Some(ec) = self.ec else { return };
        let mut chars = raw.chars();
        while let Some(c) = chars.next() {
            if c == ec {
                match chars.next() {
                    Some('}') => {
                        self.conds.pop();
                    }
                    Some('{') => self.conds.push(Cond { active: false }),
                    _ => {}
                }
            }
        }
    }

    /// Replaces `\$1`..`\$9`, `\$*`, `\$@` and `\n(.$` in one line of a macro body.
    fn substitute_args(&self, line: &str, args: &[String]) -> String {
        let Some(ec) = self.ec else { return line.to_string() };
        let chars: Vec<char> = line.chars().collect();
        let mut out = String::new();
        let mut i = 0;
        while i < chars.len() {
            if chars[i] == ec && chars.get(i + 1) == Some(&'$') {
                match chars.get(i + 2) {
                    Some(d) if d.is_ascii_digit() => {
                        let n = d.to_digit(10).unwrap() as usize;
                        if n >= 1 && let Some(a) = args.get(n - 1) {
                            out.push_str(a);
                        }
                        i += 3;
                        continue;
                    }
                    Some('(') | Some('[') => {
                        let (name, next) = read_name(&chars, i + 2);
                        if let Ok(n) = name.parse::<usize>() && n >= 1 && let Some(a) = args.get(n - 1) {
                            out.push_str(a);
                        }
                        i = next;
                        continue;
                    }
                    Some('*') | Some('@') => {
                        let quote = chars[i + 2] == '@';
                        let joined: Vec<String> = args.iter().map(|a| if quote { format!("\"{a}\"") } else { a.clone() }).collect();
                        out.push_str(&joined.join(" "));
                        i += 3;
                        continue;
                    }
                    _ => {}
                }
            }
            if chars[i] == ec && chars.get(i + 1) == Some(&ec) {
                out.push(ec);
                out.push(ec);
                i += 2;
                continue;
            }
            out.push(chars[i]);
            i += 1;
        }
        out.replace(&format!("{ec}n(.$"), &args.len().to_string())
    }

    /// Runs a roff request. Returns false if `name` isn't one this layer handles.
    fn request(&mut self, name: &str, argstr: &str, lineno: usize, depth: usize) -> bool {
        match name {
            "ds" | "as" => {
                let (key, value) = split_name(argstr);
                let value = value.strip_prefix('"').unwrap_or(value);
                // String values are stored unexpanded and expanded at interpolation; but the
                // value is read in copy mode, where `\\` is `\` (`.ds V \\%v1` holds `\%v1`).
                let value = match self.ec {
                    Some(ec) => value.replace(&format!("{ec}{ec}"), &ec.to_string()),
                    None => value.to_string(),
                };
                let value = value.as_str();
                let key = key.to_string();
                if name == "as" {
                    self.strings.entry(key).or_default().push_str(value);
                } else {
                    self.strings.insert(key, value.to_string());
                }
                true
            }
            "nr" => {
                let (key, rest) = split_name(argstr);
                if !key.is_empty() {
                    // The name may be built from other registers (`name\n[level]`).
                    let key = self.interpolate_name(key);
                    let key = key.as_str();
                    // The value is expanded before it is split off the (ignored) increment, so
                    // a `\w'...'` holding spaces stays whole.
                    let rest = self.expand(rest, 0);
                    let expr = rest.split_whitespace().next().unwrap_or("0").to_string();
                    let cur = *self.registers.get(key).unwrap_or(&0);
                    let v = if let Some(e) = expr.strip_prefix('+') {
                        cur + self.number(e, b'u')
                    } else if let Some(e) = expr.strip_prefix('-') {
                        cur - self.number(e, b'u')
                    } else {
                        self.number(&expr, b'u')
                    };
                    self.registers.insert(key.to_string(), v);
                }
                true
            }
            "rr" => {
                for k in argstr.split_whitespace() {
                    self.registers.remove(k);
                }
                true
            }
            "rm" => {
                for k in argstr.split_whitespace() {
                    self.strings.remove(k);
                    self.macros.remove(k);
                }
                true
            }
            "rn" => {
                let mut it = argstr.split_whitespace();
                if let (Some(a), Some(b)) = (it.next(), it.next()) {
                    if let Some(m) = self.macros.remove(a) {
                        self.macros.insert(b.to_string(), m);
                    } else if let Some(s) = self.strings.remove(a) {
                        self.strings.insert(b.to_string(), s);
                    }
                }
                true
            }
            "als" => {
                let mut it = argstr.split_whitespace();
                if let (Some(new), Some(old)) = (it.next(), it.next())
                    && let Some(m) = self.macros.get(old).cloned()
                {
                    self.macros.insert(new.to_string(), m);
                }
                true
            }
            "de" | "de1" | "dei" | "am" | "am1" | "ami" => {
                let mut it = argstr.split_whitespace();
                let Some(key) = it.next() else { return true };
                let end = it.next().unwrap_or(".").to_string();
                let body = if name.starts_with("am") { self.macros.get(key).cloned().unwrap_or_default() } else { Vec::new() };
                self.defining = Some((key.to_string(), end, body));
                true
            }
            "ig" => {
                self.ignoring = Some(argstr.split_whitespace().next().unwrap_or(".").to_string());
                true
            }
            "if" | "ie" => {
                let (cond, rest) = self.condition(argstr);
                if name == "ie" {
                    self.last_ie.push(cond);
                }
                self.conditional_body(cond, rest, lineno, depth);
                true
            }
            "el" => {
                let cond = !self.last_ie.pop().unwrap_or(true);
                self.conditional_body(cond, argstr, lineno, depth);
                true
            }
            "so" => {
                let path = argstr.trim();
                let text = self.include.and_then(|f| f(path));
                match text {
                    Some(t) if depth < MAX_DEPTH => {
                        for (i, l) in t.lines().enumerate() {
                            self.line(l, i + 1, depth + 1);
                        }
                    }
                    _ => self.diag.report(Level::Error, lineno, 0, ".so request failed", path),
                }
                true
            }
            "tr" => {
                let s: Vec<char> = self.expand(argstr.trim(), lineno).chars().collect();
                for pair in s.chunks(2) {
                    let to = pair.get(1).copied().unwrap_or(' ');
                    self.translate.insert(pair[0], to);
                }
                true
            }
            "cc" => {
                self.cc = argstr.trim().chars().next().unwrap_or('.');
                true
            }
            "ec" => {
                self.ec = Some(argstr.trim().chars().next().unwrap_or('\\'));
                true
            }
            "eo" => {
                self.ec = None;
                true
            }
            "it" => {
                // An input trap: after `n` more text lines, the macro is called. mandoc makes
                // DocBook's `.it 1 an-trap` (ending a font macro's next-line scope) a break.
                let mut it = argstr.split_whitespace();
                let n = it.next().map(|n| self.number(n, b'u')).unwrap_or(0);
                match it.next() {
                    // (Only `.it 1 an-trap`: a longer one calls the undefined macro.)
                    Some(m) if n > 0 => self.trap = Some((n as usize, if n == 1 && m == "an-trap" { String::new() } else { m.to_string() })),
                    _ => self.trap = None,
                }
                true
            }
            // Requests with no effect on terminal or HTML output.
            "hy" | "nh" | "hw" | "hc" | "ad" | "na" | "pl" | "pn" | "po" | "ps" | "vs" | "ss" | "cs" | "bd" | "uf" | "lg" | "ev" | "mk" | "rt" | "ch" | "wh" | "dt" | "itc" | "em" | "pc" | "lf" | "tm" | "tm1" | "tmc" | "ab" | "ex" | "fl" | "ftr" | "fam" | "fcolor" | "gcolor" | "defcolor" | "do" | "cp" | "nx" | "rd" | "pso" | "open" | "opena" | "write" | "close" | "trf" | "cf" | "shift" | "while" | "break" | "continue" | "blm" | "lsm" | "kern" | "nm" | "nn" | "sy" | "warn" | "hla" | "hlm" | "hpf" | "hym" | "hys" | "pvs" | "tkf" | "vpt" | "ecs" | "ecr" | "nop" | "char" | "fchar" | "schar" | "rchar" | "fschar" | "return" | "substring" | "length" | "chop" | "asciify" | "unformat" | "di" | "da" | "box" | "boxa" | "tl" | "mc" | "ns" | "rs" | "os" | "sv" | "rj" | "fp" | "fspecial" | "special" | "sizes" | "ptr" | "pm" | "psbb" | "fzoom" | "gtl" | "ss_" | "tag" | "taga" | "spreadwarn" => {
                if name == "nop" {
                    // `.nop text`: the text as a text line.
                    let t = self.expand(argstr, lineno);
                    self.emit(Line::Text { raw: t.clone(), text: t, line: lineno, last: false });
                }
                true
            }
            _ => false,
        }
    }

    /// The body of `.if`/`.ie`/`.el` after its condition: a rest-of-line, or a `\{` block.
    fn conditional_body(&mut self, cond: bool, rest: &str, lineno: usize, depth: usize) {
        let rest = rest.trim_start();
        let Some(ec) = self.ec else { return };
        let open = format!("{ec}{{");
        if let Some(body) = rest.strip_prefix(&open) {
            // Pushed before the rest of the line is processed, so a `\}` on it closes this body.
            self.conds.push(Cond { active: cond });
            let body = body.trim_start();
            if cond && !body.is_empty() {
                self.line(body, lineno, depth);
            } else if !body.is_empty() {
                self.skip_conds(body);
            }
            return;
        }
        if cond && !rest.is_empty() {
            self.line(rest, lineno, depth);
        }
    }

    /// Evaluates the condition at the start of `s`, returning it and the rest of the line.
    fn condition<'s>(&mut self, s: &'s str) -> (bool, &'s str) {
        let s = s.trim_start();
        let (neg, s) = match s.strip_prefix('!') {
            Some(r) => (true, r),
            None => (false, s),
        };
        let mut chars = s.chars();
        let (value, rest) = match chars.next() {
            // Terminal output: `n` (nroff) is true, `t` (troff) false; odd and even pages both
            // hold, as in mandoc.
            Some('n') | Some('o') => (true, chars.as_str()),
            Some('t') | Some('e') | Some('v') => (false, chars.as_str()),
            Some('d') | Some('r') | Some('c') | Some('m') | Some('F') | Some('S') => {
                let kind = s.as_bytes()[0];
                let rest = chars.as_str().trim_start();
                let (name, rest) = split_name(rest);
                let v = match kind {
                    b'd' => self.strings.contains_key(name) || self.macros.contains_key(name),
                    b'r' => self.registers.contains_key(name),
                    b'c' => true,
                    _ => false,
                };
                (v, rest)
            }
            Some(q) if !q.is_ascii_alphanumeric() && q != '(' && q != '-' && q != '+' && q != '\\' => {
                // `'a'b'`: string comparison.
                let body = chars.as_str();
                let mut parts = body.splitn(3, q);
                let a = parts.next().unwrap_or("");
                let b = parts.next().unwrap_or("");
                let rest = parts.next().unwrap_or("");
                let ea = self.expand(a, 0);
                let eb = self.expand(b, 0);
                (ea == eb, rest)
            }
            _ => {
                // A numeric expression, up to the first space.
                let end = s.find([' ', '\t']).unwrap_or(s.len());
                let expr = self.expand(&s[..end], 0);
                (self.number(&expr, b'u') > 0, &s[end..])
            }
        };
        (value != neg, rest)
    }

    /// A numeric expression in basic units: numbers with an optional scaling unit (`unit` when
    /// there is none), `+ - * / %`, comparisons and parentheses, left to right as roff
    /// evaluates them. On a terminal an en and an em are both 24 units, an inch 240.
    fn number(&self, s: &str, unit: u8) -> i64 {
        fn scale(u: u8) -> f64 {
            match u {
                b'i' => 240.0,
                b'c' => 240.0 / 2.54,
                b'p' => 240.0 / 72.0,
                b'P' => 40.0,
                b'm' | b'n' => 24.0,
                b'v' => 40.0,
                b'M' => 0.24,
                _ => 1.0,
            }
        }
        fn term(b: &[u8], i: &mut usize, unit: u8) -> i64 {
            if *i < b.len() && b[*i] == b'(' {
                *i += 1;
                let v = expr(b, i, unit);
                if *i < b.len() && b[*i] == b')' {
                    *i += 1;
                }
                return v;
            }
            let neg = if *i < b.len() && (b[*i] == b'-' || b[*i] == b'+') {
                *i += 1;
                b[*i - 1] == b'-'
            } else {
                false
            };
            let start = *i;
            while *i < b.len() && (b[*i].is_ascii_digit() || b[*i] == b'.') {
                *i += 1;
            }
            let n: f64 = std::str::from_utf8(&b[start..*i]).unwrap().parse().unwrap_or(0.0);
            let u = if *i < b.len() && b"icpPmMnuvsfz".contains(&b[*i]) {
                *i += 1;
                b[*i - 1]
            } else {
                unit
            };
            let v = (n * scale(u)) as i64;
            if neg { -v } else { v }
        }
        fn expr(b: &[u8], i: &mut usize, unit: u8) -> i64 {
            let mut v = term(b, i, unit);
            while *i < b.len() {
                let op = b[*i];
                let two = if *i + 1 < b.len() { &b[*i..*i + 2] } else { &b[*i..*i + 1] };
                let (len, f): (usize, fn(i64, i64) -> i64) = match (op, two) {
                    (_, b"<=") => (2, |a, b| (a <= b) as i64),
                    (_, b">=") => (2, |a, b| (a >= b) as i64),
                    (_, b"==") => (2, |a, b| (a == b) as i64),
                    (_, b"<>") => (2, |a, b| (a != b) as i64),
                    (b'<', _) => (1, |a, b| (a < b) as i64),
                    (b'>', _) => (1, |a, b| (a > b) as i64),
                    (b'=', _) => (1, |a, b| (a == b) as i64),
                    (b'+', _) => (1, |a, b| a + b),
                    (b'-', _) => (1, |a, b| a - b),
                    (b'*', _) => (1, |a, b| a * b),
                    (b'/', _) => (1, |a, b| if b == 0 { 0 } else { a / b }),
                    (b'%', _) => (1, |a, b| if b == 0 { 0 } else { a % b }),
                    (b'&', _) => (1, |a, b| (a > 0 && b > 0) as i64),
                    (b':', _) => (1, |a, b| (a > 0 || b > 0) as i64),
                    _ => break,
                };
                *i += len;
                let r = term(b, i, unit);
                v = f(v, r);
            }
            v
        }
        let s: String = s.trim().chars().filter(|c| !is_marker(*c)).collect();
        let mut i = 0;
        expr(s.as_bytes(), &mut i, unit)
    }

    /// Keeps man(7)'s `an-margin` register as mandoc does: an `.RS` with a width adds it (from
    /// 168, the body margin in basic units), and `.RE` restores what that `.RS` found. Pages
    /// generated by rst2man read it to restore their indentation.
    fn track_rs(&mut self, name: &str, args: &[String]) {
        const KEY: &str = "an-margin";
        match name {
            "RS" => {
                let cur = self.registers.get(KEY).copied();
                self.rs_saved.push(cur);
                let w = args.first().filter(|a| !a.is_empty()).map(|a| self.number(a, b'n'));
                // (A negative width adds nothing, but still sets it.)
                if let Some(w) = w {
                    self.registers.insert(KEY.to_string(), cur.unwrap_or(168) + w.max(0));
                }
            }
            "RE" => {
                let v = self.rs_saved.pop().flatten().unwrap_or(168);
                self.registers.insert(KEY.to_string(), v);
            }
            _ => {}
        }
    }

    /// Expands escapes in the name position of a control line (`.\*[name]` is rare but legal).
    fn interpolate_name(&mut self, name: &str) -> String {
        if name.contains('\\') { self.expand(name, 0) } else { name.to_string() }
    }

    /// A macro line's arguments, as roff finds them: strings, registers and macro arguments
    /// are interpolated first (so a string holding spaces yields several arguments), then the
    /// line is split at unescaped spaces and quotes, then each argument's remaining escapes are
    /// decoded. Splitting after full decoding would take an escaped quote (`\(dq`) for a real one.
    fn macro_args(&mut self, argstr: &str, lineno: usize) -> Vec<String> {
        let raw = self.interpolate(argstr, lineno, 0);
        let Some(ec) = self.ec else { return split_args(&raw, true) };
        split_raw(&raw, ec).into_iter().map(|a| self.expand(&a, lineno)).collect()
    }

    /// Replaces `\*` strings, `\n` registers and `\$` arguments, leaving other escapes as typed.
    fn interpolate(&mut self, s: &str, lineno: usize, depth: usize) -> String {
        let Some(ec) = self.ec else { return s.to_string() };
        let chars: Vec<char> = s.chars().collect();
        let mut out = String::new();
        let mut i = 0;
        while i < chars.len() {
            if chars[i] != ec || i + 1 >= chars.len() {
                out.push(chars[i]);
                i += 1;
                continue;
            }
            match chars[i + 1] {
                '*' => {
                    let (name, next) = read_name(&chars, i + 2);
                    i = next;
                    let name = name.split_whitespace().next().unwrap_or("").to_string();
                    match self.strings.get(&name).cloned() {
                        // A quote from a string is a literal character, not an argument delimiter.
                        Some(v) if depth < MAX_DEPTH => out.push_str(&self.interpolate(&v, lineno, depth + 1).replace('"', &format!("{ec}(dq"))),
                        Some(_) => {}
                        None => self.diag.report(Level::Warning, lineno, 0, "undefined string, using \"\"", &name),
                    }
                }
                'n' | '$' => {
                    // Decoded here, with the full escape expander, so that they can't split.
                    let start = i;
                    let mut j = i + 2;
                    if matches!(chars.get(j), Some('+') | Some('-')) && chars[i + 1] == 'n' {
                        j += 1;
                    }
                    let (_, next) = if chars.get(j) == Some(&ec) { (String::new(), (j + 3).min(chars.len())) } else { read_name(&chars, j) };
                    let esc: String = chars[start..next].iter().collect();
                    out.push_str(&self.expand_depth(&esc, lineno, depth + 1));
                    i = next;
                }
                c => {
                    out.push(ec);
                    out.push(c);
                    i += 2;
                }
            }
        }
        out
    }

    /// Decodes escapes in `s` (see the module comment).
    pub fn expand(&mut self, s: &str, lineno: usize) -> String {
        self.expand_depth(s, lineno, 0)
    }

    fn expand_depth(&mut self, s: &str, lineno: usize, depth: usize) -> String {
        let Some(ec) = self.escape_char() else { return s.to_string() };
        let mut out = String::with_capacity(s.len());
        let chars: Vec<char> = s.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            let c = chars[i];
            if c != ec {
                out.push(c);
                i += 1;
                continue;
            }
            i += 1;
            let Some(&e) = chars.get(i) else {
                // A trailing backslash: a line continuation, handled by callers as nothing.
                break;
            };
            i += 1;
            match e {
                '"' | '#' => break,
                'e' | '\\' => out.push(mark::BACKSLASH),
                '-' => out.push(mark::MINUS),
                '&' => out.push(mark::ZERO),
                ' ' | '~' | '0' => out.push(mark::NBSP),
                '%' => out.push(mark::NOHYPH),
                ':' => out.push(mark::BREAK),
                '|' | '^' | ',' | '/' | 'a' | 'd' | 'u' | 'r' | 'p' | 'E' | ')' | 'z' | '{' | '}' => {
                    // No output on a terminal. (`\{`/`\}` are handled by the condition code.)
                }
                'c' => {
                    if i >= chars.len() {
                        out.push(mark::CONT);
                    }
                }
                't' => out.push('\t'),
                '.' => out.push('.'),
                '\'' => out.push('\u{00B4}'),
                '`' => out.push('`'),
                '_' => out.push('_'),
                '!' => {}
                'f' => {
                    // The name may come from a string: `\f\*[B-Font]`.
                    let (name, next) = if chars.get(i) == Some(&ec) && chars.get(i + 1) == Some(&'*') {
                        let (sname, after) = read_name(&chars, i + 2);
                        let v: Vec<char> = self.strings.get(&sname).map(|v| v.chars().collect()).unwrap_or_default();
                        (read_name(&v, 0).0, after)
                    } else {
                        read_name(&chars, i)
                    };
                    i = next;
                    out.extend(font_mark(&name));
                }
                's' => {
                    // Size: \sN, \s±N, \s(NN, \s[N], \s'N'.
                    if matches!(chars.get(i), Some('+') | Some('-')) {
                        i += 1;
                    }
                    match chars.get(i) {
                        Some('(') => i += 3,
                        Some('[') | Some('\'') => {
                            let close = if chars[i] == '[' { ']' } else { '\'' };
                            i += 1;
                            while i < chars.len() && chars[i] != close {
                                i += 1;
                            }
                            i += 1;
                        }
                        Some(d) if d.is_ascii_digit() => {
                            i += 1;
                            // \s1 through \s3 may take a second digit.
                            if matches!(chars[i - 1], '1'..='3') && chars.get(i).is_some_and(|c| c.is_ascii_digit()) {
                                i += 1;
                            }
                        }
                        _ => {}
                    }
                }
                'm' | 'M' | 'F' | 'V' | 'Y' | 'k' | 'O' => {
                    let (_, next) = read_name(&chars, i);
                    i = next;
                }
                'h' | 'v' | 'w' | 'o' | 'b' | 'x' | 'l' | 'L' | 'D' | 'X' | 'R' | 'S' | 'H' | 'Z' | 'A' | 'B' => {
                    // Quoted-argument escapes.
                    let delim = chars.get(i).copied().unwrap_or('\'');
                    i += 1;
                    let start = i.min(chars.len()); // the argument may be missing at the end of the input
                    while i < chars.len() && chars[i] != delim {
                        i += 1;
                    }
                    let arg: String = chars[start..i.min(chars.len())].iter().collect();
                    i += 1;
                    match e {
                        'l' => {
                            // A horizontal line: its length, then optionally the character to
                            // draw it with (an underscore by default).
                            // A length that rounds to nothing, or is negative, draws the rule.
                            let arg = self.expand_depth(&arg, lineno, depth + 1);
                            let sign = arg.chars().take_while(|c| *c == '-' || *c == '+').count();
                            let negative = arg.starts_with('-');
                            let body = &arg[sign..];
                            let digits: String = body.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
                            let rest = &body[digits.len()..];
                            let unit_len = rest.chars().take(1).filter(|c| "icpPumnvMfsz".contains(*c)).count();
                            let n = if negative { 0 } else { scale_cols(&body[..digits.len() + unit_len.min(1)]) as i64 };
                            let draw = &rest[unit_len.min(1)..];
                            let ch = if draw.is_empty() { "_".to_string() } else { draw.to_string() };
                            if n <= 0 {
                                out.push(mark::RULE);
                                out.push_str(&ch);
                                out.push(mark::RULE);
                            }
                            if n > 0 {
                                out.push(mark::LINE);
                                for _ in 0..n.min(200) {
                                    out.push_str(&ch);
                                }
                                out.push(mark::LINE);
                            }
                        }
                        'h' => {
                            // Horizontal motion: whole ens become spaces, as mandoc does.
                            // In ems by default; whole columns on a terminal, as mandoc rounds.
                            let arg = self.expand_depth(&arg, lineno, depth + 1);
                            let n = (self.number(&arg, b'm') as f64 / 24.0).round() as i64;
                            let c = if n < 0 { mark::BACK } else { mark::NBSP };
                            // (Bracketed: HTML moves nothing.)
                            if n != 0 {
                                out.push(mark::LINE);
                                for _ in 0..n.unsigned_abs().min(80) {
                                    out.push(c);
                                }
                                out.push(mark::LINE);
                            }
                        }
                        'w' => {
                            // Markers for printable escapes (`\-`, `\ `, `\e`) take a column.
                            let printable = |c: char| !is_marker(c) || matches!(c, mark::NBSP | mark::MINUS | mark::BACKSLASH);
                            let w = self.expand_depth(&arg, lineno, depth + 1).chars().filter(|c| printable(*c)).count();
                            out.push_str(&(w * 24).to_string());
                        }
                        'o' => out.push_str(&arg),
                        'Z' => out.push_str(&self.expand_depth(&arg, lineno, depth + 1)),
                        'A' => out.push('1'),
                        'B' => out.push(if self.number(&arg, b'u') != 0 || arg.chars().any(|c| c.is_ascii_digit()) { '1' } else { '0' }),
                        _ => {}
                    }
                }
                'N' => {
                    let delim = chars.get(i).copied().unwrap_or('\'');
                    i += 1;
                    let start = i.min(chars.len()); // the argument may be missing at the end of the input
                    while i < chars.len() && chars[i] != delim {
                        i += 1;
                    }
                    let n: String = chars[start..i.min(chars.len())].iter().collect();
                    i += 1;
                    if let Some(ch) = n.parse::<u32>().ok().and_then(char::from_u32) {
                        out.push(ch);
                    }
                }
                'C' => {
                    let delim = chars.get(i).copied().unwrap_or('\'');
                    i += 1;
                    let start = i.min(chars.len()); // the argument may be missing at the end of the input
                    while i < chars.len() && chars[i] != delim {
                        i += 1;
                    }
                    let name: String = chars[start..i.min(chars.len())].iter().collect();
                    i += 1;
                    out.push_str(&self.special(&name, lineno));
                }
                '(' | '[' => {
                    let (name, next) = read_name(&chars, i - 1);
                    i = next;
                    out.push_str(&self.special(&name, lineno));
                }
                '*' => {
                    let (name, next) = read_name(&chars, i);
                    i = next;
                    let name = if name.contains(ec) && depth < MAX_DEPTH { self.expand_depth(&name, lineno, depth + 1) } else { name };
                    // `\*[name arg ...]` passes arguments; take the name.
                    let name = name.split_whitespace().next().unwrap_or("").to_string();
                    match self.strings.get(&name).cloned() {
                        Some(v) if depth < MAX_DEPTH => out.push_str(&self.expand_depth(&v, lineno, depth + 1)),
                        Some(_) => {}
                        None => {
                            self.diag.report(Level::Warning, lineno, 0, "undefined string, using \"\"", &name);
                        }
                    }
                }
                'n' => {
                    let mut incr = 0;
                    if matches!(chars.get(i), Some('+') | Some('-')) {
                        incr = if chars[i] == '+' { 1 } else { -1 };
                        i += 1;
                    }
                    let (name, next) = if chars.get(i) == Some(&ec) {
                        // An escape as the name (`\n\n"`): the name is what it interpolates to.
                        let mut j = i + 1;
                        let nested: String = if chars.get(j) == Some(&'n') {
                            j += 1;
                            let (inner, after) = read_name(&chars, j);
                            j = after;
                            self.registers.get(&inner).copied().unwrap_or(0).to_string()
                        } else {
                            j += 1;
                            String::new()
                        };
                        (nested, j)
                    } else {
                        read_name(&chars, i)
                    };
                    i = next;
                    let name = if name.contains(ec) && depth < MAX_DEPTH { self.expand_depth(&name, lineno, depth + 1) } else { name };
                    let v = self.registers.entry(name.clone()).or_insert(0);
                    *v += incr;
                    let v = *v;
                    out.push_str(&match name.as_str() {
                        // Built-in registers: the output line length and indentation, in basic
                        // units, and the troff/nroff mode.
                        // `.g` is 1: pages test it to use groff's features, which mandoc and
                        // this formatter provide.
                        ".T" | ".A" | ".g" => "1".to_string(),
                        ".$" => self.frames.last().map(|f| f.len()).unwrap_or(0).to_string(),
                        _ => v.to_string(),
                    });
                }
                '$' => {
                    let frame = self.frames.last().cloned().unwrap_or_default();
                    match chars.get(i) {
                        Some('*') | Some('@') => {
                            let quote = chars[i] == '@';
                            i += 1;
                            let joined: Vec<String> = frame.iter().map(|a| if quote { format!("\"{a}\"") } else { a.clone() }).collect();
                            out.push_str(&joined.join(" "));
                        }
                        _ => {
                            let (name, next) = read_name(&chars, i);
                            i = next;
                            if let Ok(n) = name.parse::<usize>()
                                && n >= 1
                                && let Some(a) = frame.get(n - 1)
                            {
                                // Arguments were expanded when the macro was called.
                                out.push_str(a);
                            }
                        }
                    }
                }
                'g' | 'j' | 'P' => {
                    let (_, next) = read_name(&chars, i);
                    i = next;
                }
                c if c == ec => out.push(mark::BACKSLASH),
                other => {
                    // An unknown escape prints its character, as in roff.
                    self.diag.report(Level::Warning, lineno, 0, "undefined escape, printing literally", &format!("\\{other}"));
                    out.push(other);
                }
            }
        }
        out
    }

    fn special(&mut self, name: &str, lineno: usize) -> String {
        if let Some((u, _)) = chars::lookup(name) {
            return u.to_string();
        }
        // `\[uXXXX]` and `\[uXXXX_YYYY]`.
        if let Some(hex) = name.strip_prefix('u') {
            let s: Option<String> = hex.split('_').map(|h| u32::from_str_radix(h, 16).ok().and_then(char::from_u32)).collect();
            if let Some(s) = s {
                return s;
            }
        }
        // `\[char65]`.
        if let Some(n) = name.strip_prefix("char")
            && let Some(c) = n.parse::<u32>().ok().and_then(char::from_u32)
        {
            return c.to_string();
        }
        self.diag.report(Level::Warning, lineno, 0, "invalid special character", name);
        String::new()
    }
}

pub(crate) fn is_marker(c: char) -> bool {
    ('\u{E000}'..='\u{E01F}').contains(&c)
}

/// A roff length in terminal columns: `n`/`m` and no unit are columns, `i` ten, `c` about four,
/// `p` a seventh.
fn scale_cols(s: &str) -> usize {
    let digits: String = s.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
    let v: f64 = digits.parse().unwrap_or(0.0);
    let cols = match &s[digits.len()..] {
        "i" => v * 10.0,
        "c" => v * 10.0 / 2.54,
        "p" => v / 7.2,
        "P" => v * 10.0 / 6.0,
        "u" => v / 24.0,
        _ => v,
    };
    cols.round() as usize
}

/// The font marker for a `\f` name; `None` for a name mandoc doesn't know, which it ignores.
pub fn font_mark(name: &str) -> Option<char> {
    Some(match name {
        "B" | "3" => mark::FONT_B,
        "I" | "2" => mark::FONT_I,
        "CB" => mark::FONT_CB,
        "CI" => mark::FONT_CI,
        "BI" | "4" => mark::FONT_BI,
        "CW" | "CR" => mark::FONT_CW,
        "P" | "" => mark::FONT_P,
        "R" | "1" => mark::FONT_R,
        _ => return None,
    })
}

/// Reads an escape's name at `chars[i]`: one character, `(xx`, or `[name]`. Returns the name and
/// the index after it.
fn read_name(chars: &[char], i: usize) -> (String, usize) {
    match chars.get(i) {
        Some('(') => {
            let n: String = chars.iter().skip(i + 1).take(2).collect();
            (n, (i + 3).min(chars.len()))
        }
        Some('[') => {
            // Brackets nest: `\n[a\n[b]]` names a register built from another.
            let mut j = i + 1;
            let mut depth = 0;
            while j < chars.len() && (chars[j] != ']' || depth > 0) {
                match chars[j] {
                    '[' => depth += 1,
                    ']' => depth -= 1,
                    _ => {}
                }
                j += 1;
            }
            (chars[i + 1..j].iter().collect(), (j + 1).min(chars.len()))
        }
        Some(&c) => (c.to_string(), i + 1),
        None => (String::new(), i),
    }
}

/// Removes a `\"` comment (not one escaped as `\\"`).
fn strip_comment(s: &str, ec: Option<char>) -> &str {
    let Some(ec) = ec else { return s };
    let b: Vec<(usize, char)> = s.char_indices().collect();
    let mut i = 0;
    while i < b.len() {
        if b[i].1 == ec {
            if let Some(&(_, n)) = b.get(i + 1) {
                if n == '"' || n == '#' {
                    return s[..b[i].0].trim_end_matches([' ', '\t']);
                }
                i += 2;
                continue;
            }
        }
        i += 1;
    }
    s
}

fn is_end_marker(raw: &str, cc: char, end: &str) -> bool {
    let rest = raw.strip_prefix(cc).or_else(|| raw.strip_prefix('\'')).map(|r| r.trim_start());
    rest.is_some_and(|r| split_name(r).0 == end)
}

/// Splits a request or macro name from its arguments.
fn split_name(s: &str) -> (&str, &str) {
    let end = s.find([' ', '\t']).unwrap_or(s.len());
    (&s[..end], s[end..].trim_start_matches([' ', '\t']))
}

/// Splits raw (still escaped) macro arguments at unescaped spaces, honoring double quotes
/// (`""` inside quotes is one quote). Escapes are copied through for decoding later.
fn split_raw(s: &str, ec: char) -> Vec<String> {
    let chars: Vec<char> = s.chars().collect();
    let mut args = Vec::new();
    let mut i = 0;
    loop {
        while i < chars.len() && (chars[i] == ' ' || chars[i] == '\t') {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let mut arg = String::new();
        let quoted = chars[i] == '"';
        if quoted {
            i += 1;
        }
        while i < chars.len() {
            let c = chars[i];
            if c == ec && i + 1 < chars.len() {
                arg.push(c);
                arg.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if quoted && c == '"' {
                if chars.get(i + 1) == Some(&'"') {
                    arg.push('"');
                    i += 2;
                    continue;
                }
                i += 1;
                break;
            }
            if !quoted && (c == ' ' || c == '\t') {
                break;
            }
            arg.push(c);
            i += 1;
        }
        args.push(arg);
    }
    args
}

/// Splits macro arguments at spaces, honoring double quotes (`""` inside quotes is one quote).
/// Escapes have already been decoded, so an escaped space is [`mark::NBSP`] and doesn't split.
pub fn split_args(s: &str, _macro_line: bool) -> Vec<String> {
    let mut args = Vec::new();
    let mut chars = s.chars().peekable();
    loop {
        while chars.peek().is_some_and(|c| *c == ' ' || *c == '\t') {
            chars.next();
        }
        let Some(&first) = chars.peek() else { break };
        let mut arg = String::new();
        if first == '"' {
            chars.next();
            loop {
                match chars.next() {
                    None => break,
                    Some('"') => {
                        if chars.peek() == Some(&'"') {
                            chars.next();
                            arg.push('"');
                        } else {
                            break;
                        }
                    }
                    Some(c) => arg.push(c),
                }
            }
        } else {
            while let Some(&c) = chars.peek() {
                if c == ' ' || c == '\t' {
                    break;
                }
                arg.push(c);
                chars.next();
            }
        }
        args.push(arg);
    }
    args
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(input: &str) -> Vec<Line> {
        let mut d = Diagnostics::new("t");
        Roff::new(&mut d).run(input)
    }

    #[test]
    fn strings_and_escapes() {
        let l = run(".ds Xx hello\n\\*(Xx \\(em \\fBb\\fR\n");
        assert_eq!(l, vec![Line::Text { text: format!("hello \u{2014} {}b{}", mark::FONT_B, mark::FONT_R), raw: "\\*(Xx \\(em \\fBb\\fR".into(), line: 2, last: true }]);
    }

    #[test]
    fn macros_and_args() {
        let l = run(".de XX\n.YY \\\\$2 \\\\$1\n..\n.XX a \"b c\"\n");
        assert_eq!(l, vec![Line::Macro { name: "YY".into(), args: vec!["b".into(), "c".into(), "a".into()], line: 4, col: 2, raw: "YY b c a".into(), no_break: false, trailing: None }]);
    }

    #[test]
    fn conditionals() {
        let l = run(".if n on\n.if t off\n.ie '\\*(Zz'' empty\n.el not\n.if 1 \\{\\\nyes\n.\\}\n.if 0 \\{\nno\n.\\}\nafter\n");
        let texts: Vec<String> = l.iter().filter_map(|l| if let Line::Text { text, .. } = l { Some(text.clone()) } else { None }).collect();
        assert_eq!(texts, ["on", "empty", "yes", "after"]);
        let l = run(".if 1 \\{ one \\}\n.if 0 \\{ two \\}\nthree\n");
        let texts: Vec<String> = l.iter().filter_map(|l| if let Line::Text { text, .. } = l { Some(text.trim().to_string()) } else { None }).collect();
        assert_eq!(texts, ["one", "three"]);
    }

    #[test]
    fn quoting() {
        assert_eq!(split_args("a \"b c\" \"d \"\"e\"\"\"", true), ["a", "b c", "d \"e\""]);
    }
}
