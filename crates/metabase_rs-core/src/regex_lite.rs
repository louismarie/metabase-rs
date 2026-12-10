use crate::error::QueryError;

const MAX_PATTERN_LEN: usize = 2048;
const MAX_REGEX_STEPS: usize = 250_000;
const MAX_PARSE_DEPTH: usize = 64;

#[derive(Debug, Clone)]
enum Node {
    Seq(Vec<Node>),
    Alt(Vec<Node>),
    Group {
        index: Option<usize>,
        inner: Box<Node>,
    },
    Repeat {
        inner: Box<Node>,
        min: usize,
        max: Option<usize>,
        lazy: bool,
    },
    Atom(Atom),
}

#[derive(Debug, Clone)]
enum Atom {
    Literal(char),
    Any,
    StartAnchor,
    EndAnchor,
    Digit(bool),
    Word(bool),
    Space(bool),
    CharClass {
        negated: bool,
        ranges: Vec<ClassItem>,
    },
}

#[derive(Debug, Clone)]
enum ClassItem {
    Single(char),
    Range(char, char),
    Digit(bool),
    Word(bool),
    Space(bool),
}

struct Parser<'a> {
    chars: Vec<char>,
    pos: usize,
    next_group: usize,
    _phantom: std::marker::PhantomData<&'a ()>,
}

impl<'a> Parser<'a> {
    fn new(pattern: &'a str) -> Result<Self, QueryError> {
        if pattern.len() > MAX_PATTERN_LEN {
            return Err(QueryError::InvalidMbql(format!(
                "regex pattern exceeds maximum length of {MAX_PATTERN_LEN} bytes"
            )));
        }
        if pattern.contains('\0') {
            return Err(QueryError::InvalidMbql(
                "regex pattern cannot contain NUL bytes".into(),
            ));
        }
        Ok(Self {
            chars: pattern.chars().collect(),
            pos: 0,
            next_group: 1,
            _phantom: std::marker::PhantomData,
        })
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.chars.get(self.pos).copied()?;
        self.pos += 1;
        Some(ch)
    }

    fn parse_alt(&mut self, depth: usize) -> Result<Node, QueryError> {
        if depth > MAX_PARSE_DEPTH {
            return Err(QueryError::InvalidMbql(
                "regex pattern nesting depth exceeded".into(),
            ));
        }
        let mut branches = vec![self.parse_seq(depth + 1)?];
        while self.peek() == Some('|') {
            self.bump();
            branches.push(self.parse_seq(depth + 1)?);
        }
        if branches.len() == 1 {
            Ok(branches.into_iter().next().unwrap_or(Node::Seq(Vec::new())))
        } else {
            Ok(Node::Alt(branches))
        }
    }

    fn parse_seq(&mut self, depth: usize) -> Result<Node, QueryError> {
        let mut items = Vec::new();
        while let Some(ch) = self.peek() {
            if ch == ')' || ch == '|' {
                break;
            }
            let atom = self.parse_atom(depth)?;
            let quantified = self.parse_quantifier(atom)?;
            items.push(quantified);
        }
        if items.len() == 1 {
            Ok(items.into_iter().next().unwrap_or(Node::Seq(Vec::new())))
        } else {
            Ok(Node::Seq(items))
        }
    }

    fn parse_atom(&mut self, depth: usize) -> Result<Node, QueryError> {
        let ch = self
            .bump()
            .ok_or_else(|| QueryError::InvalidMbql("unexpected end of regex pattern".into()))?;
        match ch {
            '(' => {
                let index = if self.chars.get(self.pos) == Some(&'?')
                    && self.chars.get(self.pos + 1) == Some(&':')
                {
                    self.pos += 2;
                    None
                } else {
                    let idx = self.next_group;
                    self.next_group = self.next_group.saturating_add(1);
                    Some(idx)
                };
                let inner = self.parse_alt(depth + 1)?;
                if self.bump() != Some(')') {
                    return Err(QueryError::InvalidMbql(
                        "unclosed '(' in regex pattern".into(),
                    ));
                }
                Ok(Node::Group {
                    index,
                    inner: Box::new(inner),
                })
            }
            '[' => self.parse_char_class(),
            '^' => Ok(Node::Atom(Atom::StartAnchor)),
            '$' => Ok(Node::Atom(Atom::EndAnchor)),
            '.' => Ok(Node::Atom(Atom::Any)),
            '\\' => self.parse_escape(),
            '*' | '+' | '?' => Err(QueryError::InvalidMbql(format!(
                "unexpected quantifier '{ch}' in regex pattern"
            ))),
            other => Ok(Node::Atom(Atom::Literal(other))),
        }
    }

    fn parse_escape(&mut self) -> Result<Node, QueryError> {
        let esc = self
            .bump()
            .ok_or_else(|| QueryError::InvalidMbql("trailing backslash in regex pattern".into()))?;
        match esc {
            'd' => Ok(Node::Atom(Atom::Digit(false))),
            'D' => Ok(Node::Atom(Atom::Digit(true))),
            'w' => Ok(Node::Atom(Atom::Word(false))),
            'W' => Ok(Node::Atom(Atom::Word(true))),
            's' => Ok(Node::Atom(Atom::Space(false))),
            'S' => Ok(Node::Atom(Atom::Space(true))),
            'n' => Ok(Node::Atom(Atom::Literal('\n'))),
            'r' => Ok(Node::Atom(Atom::Literal('\r'))),
            't' => Ok(Node::Atom(Atom::Literal('\t'))),
            other => Ok(Node::Atom(Atom::Literal(other))),
        }
    }

    fn parse_char_class(&mut self) -> Result<Node, QueryError> {
        let negated = if self.peek() == Some('^') {
            self.bump();
            true
        } else {
            false
        };
        let mut ranges = Vec::new();
        let mut first = true;
        while let Some(ch) = self.peek() {
            if ch == ']' && !first {
                self.bump();
                return Ok(Node::Atom(Atom::CharClass { negated, ranges }));
            }
            first = false;
            let item = self.parse_class_atom()?;
            if let ClassItem::Single(start_ch) = item {
                if self.peek() == Some('-') && self.chars.get(self.pos + 1) != Some(&']') {
                    self.bump(); // consume '-'
                    if let ClassItem::Single(end_ch) = self.parse_class_atom()? {
                        let (lo, hi) = if start_ch <= end_ch {
                            (start_ch, end_ch)
                        } else {
                            (end_ch, start_ch)
                        };
                        ranges.push(ClassItem::Range(lo, hi));
                        continue;
                    }
                    ranges.push(ClassItem::Single(start_ch));
                    ranges.push(ClassItem::Single('-'));
                    continue;
                }
            }
            ranges.push(item);
        }
        Err(QueryError::InvalidMbql(
            "unclosed '[' character class in regex pattern".into(),
        ))
    }

    fn parse_class_atom(&mut self) -> Result<ClassItem, QueryError> {
        let ch = self.bump().ok_or_else(|| {
            QueryError::InvalidMbql("unexpected end inside regex character class".into())
        })?;
        if ch == '\\' {
            let esc = self.bump().ok_or_else(|| {
                QueryError::InvalidMbql("trailing backslash in regex character class".into())
            })?;
            match esc {
                'd' => Ok(ClassItem::Digit(false)),
                'D' => Ok(ClassItem::Digit(true)),
                'w' => Ok(ClassItem::Word(false)),
                'W' => Ok(ClassItem::Word(true)),
                's' => Ok(ClassItem::Space(false)),
                'S' => Ok(ClassItem::Space(true)),
                'n' => Ok(ClassItem::Single('\n')),
                'r' => Ok(ClassItem::Single('\r')),
                't' => Ok(ClassItem::Single('\t')),
                other => Ok(ClassItem::Single(other)),
            }
        } else {
            Ok(ClassItem::Single(ch))
        }
    }

    fn parse_quantifier(&mut self, node: Node) -> Result<Node, QueryError> {
        let Some(ch) = self.peek() else {
            return Ok(node);
        };
        let (min, max) = match ch {
            '*' => {
                self.bump();
                (0, None)
            }
            '+' => {
                self.bump();
                (1, None)
            }
            '?' => {
                self.bump();
                (0, Some(1))
            }
            '{' => {
                let saved = self.pos;
                if let Some(bounds) = self.try_parse_brace_quantifier() {
                    bounds
                } else {
                    self.pos = saved;
                    return Ok(node);
                }
            }
            _ => return Ok(node),
        };
        let lazy = if self.peek() == Some('?') {
            self.bump();
            true
        } else {
            false
        };
        Ok(Node::Repeat {
            inner: Box::new(node),
            min,
            max,
            lazy,
        })
    }

    fn try_parse_brace_quantifier(&mut self) -> Option<(usize, Option<usize>)> {
        if self.bump() != Some('{') {
            return None;
        }
        let min = self.read_usize()?;
        match self.peek() {
            Some('}') => {
                self.bump();
                Some((min, Some(min)))
            }
            Some(',') => {
                self.bump();
                if self.peek() == Some('}') {
                    self.bump();
                    Some((min, None))
                } else {
                    let max = self.read_usize()?;
                    if self.bump() == Some('}') && max >= min {
                        Some((min, Some(max)))
                    } else {
                        None
                    }
                }
            }
            _ => None,
        }
    }

    fn read_usize(&mut self) -> Option<usize> {
        let start = self.pos;
        let mut val: usize = 0;
        while let Some(ch) = self.peek() {
            if let Some(d) = ch.to_digit(10) {
                self.bump();
                val = val.checked_mul(10)?.checked_add(d as usize)?;
            } else {
                break;
            }
        }
        if self.pos == start {
            None
        } else {
            Some(val)
        }
    }
}

#[derive(Clone)]
struct MatchState {
    pos: usize,
    captures: Vec<Option<(usize, usize)>>,
}

struct Matcher<'a> {
    chars: &'a [char],
    case_sensitive: bool,
    steps: usize,
}

impl<'a> Matcher<'a> {
    fn chars_eq(&self, a: char, b: char) -> bool {
        if self.case_sensitive {
            a == b
        } else {
            a.eq_ignore_ascii_case(&b)
        }
    }

    fn atom_matches_char(&self, atom: &Atom, ch: char) -> bool {
        match atom {
            Atom::Literal(lit) => self.chars_eq(ch, *lit),
            Atom::Any => ch != '\n',
            Atom::Digit(neg) => ch.is_ascii_digit() ^ *neg,
            Atom::Word(neg) => (ch.is_ascii_alphanumeric() || ch == '_') ^ *neg,
            Atom::Space(neg) => ch.is_whitespace() ^ *neg,
            Atom::CharClass { negated, ranges } => {
                let mut matched = false;
                for item in ranges {
                    let hit = match item {
                        ClassItem::Single(c) => self.chars_eq(ch, *c),
                        ClassItem::Range(lo, hi) => {
                            if self.case_sensitive {
                                ch >= *lo && ch <= *hi
                            } else {
                                let lc = ch.to_ascii_lowercase();
                                lc >= lo.to_ascii_lowercase() && lc <= hi.to_ascii_lowercase()
                            }
                        }
                        ClassItem::Digit(n) => ch.is_ascii_digit() ^ *n,
                        ClassItem::Word(n) => (ch.is_ascii_alphanumeric() || ch == '_') ^ *n,
                        ClassItem::Space(n) => ch.is_whitespace() ^ *n,
                    };
                    if hit {
                        matched = true;
                        break;
                    }
                }
                matched ^ *negated
            }
            Atom::StartAnchor | Atom::EndAnchor => false,
        }
    }

    fn eval(&mut self, node: &Node, state: MatchState) -> Result<Vec<MatchState>, QueryError> {
        self.steps = self.steps.saturating_add(1);
        if self.steps > MAX_REGEX_STEPS {
            return Err(QueryError::InvalidMbql(
                "regex execution step budget exceeded".into(),
            ));
        }

        match node {
            Node::Atom(Atom::StartAnchor) => {
                if state.pos == 0 {
                    Ok(vec![state])
                } else {
                    Ok(Vec::new())
                }
            }
            Node::Atom(Atom::EndAnchor) => {
                if state.pos == self.chars.len() {
                    Ok(vec![state])
                } else {
                    Ok(Vec::new())
                }
            }
            Node::Atom(atom) => {
                if let Some(&ch) = self.chars.get(state.pos) {
                    if self.atom_matches_char(atom, ch) {
                        let mut next = state;
                        next.pos += 1;
                        return Ok(vec![next]);
                    }
                }
                Ok(Vec::new())
            }
            Node::Seq(nodes) => {
                let mut states = vec![state];
                for n in nodes {
                    let mut next_states = Vec::new();
                    for s in states {
                        let res = self.eval(n, s)?;
                        next_states.extend(res);
                        if next_states.len() > 4096 {
                            next_states.truncate(4096);
                            break;
                        }
                    }
                    if next_states.is_empty() {
                        return Ok(Vec::new());
                    }
                    states = next_states;
                }
                Ok(states)
            }
            Node::Alt(branches) => {
                let mut out = Vec::new();
                for b in branches {
                    let res = self.eval(b, state.clone())?;
                    out.extend(res);
                    if out.len() > 4096 {
                        out.truncate(4096);
                        break;
                    }
                }
                Ok(out)
            }
            Node::Group { index, inner } => {
                let start_pos = state.pos;
                let mut out = self.eval(inner, state)?;
                if let Some(group_idx) = index {
                    for s in &mut out {
                        if let Some(slot) = s.captures.get_mut(*group_idx) {
                            *slot = Some((start_pos, s.pos));
                        }
                    }
                }
                Ok(out)
            }
            Node::Repeat {
                inner,
                min,
                max,
                lazy,
            } => {
                let mut layers: Vec<Vec<MatchState>> = Vec::new();
                layers.push(vec![state]);
                let limit = max.unwrap_or(self.chars.len().saturating_add(1));
                for _ in 0..limit {
                    let Some(prev) = layers.last() else {
                        break;
                    };
                    let mut next_layer = Vec::new();
                    for s in prev {
                        let prev_pos = s.pos;
                        let stepped = self.eval(inner, s.clone())?;
                        for ns in stepped {
                            // Guard against zero-length infinite repetition loops.
                            if ns.pos > prev_pos || layers.len() <= *min {
                                next_layer.push(ns);
                            }
                        }
                        if next_layer.len() > 4096 {
                            next_layer.truncate(4096);
                            break;
                        }
                    }
                    if next_layer.is_empty() {
                        break;
                    }
                    layers.push(next_layer);
                }

                let mut results = Vec::new();
                if *lazy {
                    for layer in layers.into_iter().skip(*min) {
                        results.extend(layer);
                    }
                } else {
                    for layer in layers.into_iter().skip(*min).rev() {
                        results.extend(layer);
                    }
                }
                Ok(results)
            }
        }
    }
}

fn compile_regex(pattern: &str) -> Result<(Node, usize), QueryError> {
    let mut parser = Parser::new(pattern)?;
    let node = parser.parse_alt(0)?;
    if parser.pos != parser.chars.len() {
        return Err(QueryError::InvalidMbql(
            "unexpected ')' in regex pattern".into(),
        ));
    }
    Ok((node, parser.next_group))
}

/// Find the first regex match in `text`.
///
/// Mirrors PostgreSQL `SUBSTRING(text FROM pattern)` semantics:
/// - If the pattern defines at least one capturing group `(...)` and group 1 matched,
///   returns the text captured by group 1.
/// - Otherwise returns the full matched substring.
/// - Returns `Ok(None)` if no match is found.
pub fn regex_find_first(
    text: &str,
    pattern: &str,
    case_sensitive: bool,
) -> Result<Option<String>, QueryError> {
    let (node, group_count) = compile_regex(pattern)?;
    let chars: Vec<char> = text.chars().collect();
    let mut matcher = Matcher {
        chars: &chars,
        case_sensitive,
        steps: 0,
    };

    for start in 0..=chars.len() {
        let init = MatchState {
            pos: start,
            captures: vec![None; group_count],
        };
        let matches = matcher.eval(&node, init)?;
        if let Some(first) = matches.into_iter().next() {
            if group_count > 1 {
                if let Some(Some((g_start, g_end))) = first.captures.get(1).copied() {
                    let s: String = chars.get(g_start..g_end).unwrap_or(&[]).iter().collect();
                    return Ok(Some(s));
                }
            }
            let s: String = chars.get(start..first.pos).unwrap_or(&[]).iter().collect();
            return Ok(Some(s));
        }
    }
    Ok(None)
}

/// Return whether `pattern` matches anywhere in `text` (respecting `^` and `$` anchors).
pub fn regex_is_match(text: &str, pattern: &str, case_sensitive: bool) -> Result<bool, QueryError> {
    Ok(regex_find_first(text, pattern, case_sensitive)?.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn extracts_email_domain_capture_group_like_postgres() {
        let m = regex_find_first("alice@acme.io", "@([a-z0-9.-]+)\\.", true).ok();
        assert_eq!(m, Some(Some("acme".to_string())));

        let full = regex_find_first("order-2025-42", "[0-9]{4}-[0-9]+", true).ok();
        assert_eq!(full, Some(Some("2025-42".to_string())));
    }

    #[test]
    fn supports_anchors_alternation_and_case_insensitivity() {
        assert_eq!(
            regex_is_match("ACME-Corp", "^acme-(corp|inc)$", false).ok(),
            Some(true)
        );
        assert_eq!(
            regex_is_match("ACME-Corp", "^acme-(corp|inc)$", true).ok(),
            Some(false)
        );
        assert_eq!(
            regex_is_match("globex@de.example", "\\.example$", true).ok(),
            Some(true)
        );
    }

    #[test]
    fn rejects_invalid_or_nul_patterns_gracefully() {
        assert!(regex_find_first("abc", "(unclosed", true).is_err());
        assert!(regex_find_first("abc", "[unclosed", true).is_err());
        assert!(regex_find_first("abc", "foo\0bar", true).is_err());
    }

    proptest! {
        #[test]
        fn never_panics_on_arbitrary_text_and_patterns(
            text in ".{0,64}",
            pat in ".{0,32}",
            cs in any::<bool>(),
        ) {
            let _ = regex_find_first(&text, &pat, cs);
        }
    }
}
