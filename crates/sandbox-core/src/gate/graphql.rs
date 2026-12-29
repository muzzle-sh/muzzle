//! GraphQL classification (GATE-GQL).

use super::{GraphqlOp, percent_decode};
use crate::http::Request;

/// The operation texts of a request (GATE-GQL-001). `None` when the request carries none.
// @spec GATE-GQL-001
pub fn operation_texts(req: &Request) -> Option<Vec<String>> {
    if req.method.eq_ignore_ascii_case("GET") {
        let q = req
            .query_params()
            .into_iter()
            .find(|(k, _)| *k == "query")?
            .1;
        let plus = q.replace('+', " ");
        return Some(vec![
            String::from_utf8_lossy(&percent_decode(&plus)).into_owned(),
        ]);
    }
    let body = req.body_prefix.as_ref()?;
    let ctype = req
        .header("content-type")
        .map(|v| String::from_utf8_lossy(v).to_ascii_lowercase())
        .unwrap_or_default();
    if ctype.starts_with("application/graphql") {
        return Some(vec![String::from_utf8_lossy(&body.bytes).into_owned()]);
    }
    let v: serde_json::Value = serde_json::from_slice(&body.bytes).ok()?;
    let query = |o: &serde_json::Value| o.get("query").and_then(|q| q.as_str()).map(str::to_string);
    let texts: Vec<String> = match &v {
        serde_json::Value::Array(a) => a.iter().filter_map(query).collect(),
        o => query(o).into_iter().collect(),
    };
    (!texts.is_empty()).then_some(texts)
}

#[derive(Debug, PartialEq)]
enum Tok<'a> {
    Name(&'a str),
    Punct(u8),
    /// A non-block string: its raw text between the quotes.
    Str(&'a str),
    Value,
}

/// Tokenize GraphQL source; `None` on a lexical error (GATE-GQL-002).
fn lex(s: &str) -> Option<Vec<Tok<'_>>> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        match c {
            b' ' | b'\t' | b'\n' | b'\r' | b',' => i += 1,
            0xEF if b[i..].starts_with(&[0xEF, 0xBB, 0xBF]) => i += 3,
            b'#' => {
                while i < b.len() && b[i] != b'\n' && b[i] != b'\r' {
                    i += 1;
                }
            }
            b'"' if b[i..].starts_with(b"\"\"\"") => {
                i += 3;
                loop {
                    if i >= b.len() {
                        return None;
                    }
                    if b[i..].starts_with(b"\\\"\"\"") {
                        i += 4;
                    } else if b[i..].starts_with(b"\"\"\"") {
                        i += 3;
                        break;
                    } else {
                        i += 1;
                    }
                }
                out.push(Tok::Value);
            }
            b'"' => {
                i += 1;
                let st = i;
                loop {
                    match b.get(i) {
                        None | Some(b'\n') | Some(b'\r') => return None,
                        Some(b'\\') => i += 2,
                        Some(b'"') => {
                            i += 1;
                            break;
                        }
                        _ => i += 1,
                    }
                }
                out.push(Tok::Str(&s[st..i - 1]));
            }
            b'.' if b[i..].starts_with(b"...") => {
                out.push(Tok::Punct(b'.'));
                i += 3;
            }
            b'!' | b'$' | b'&' | b'(' | b')' | b':' | b'=' | b'@' | b'[' | b']' | b'{' | b'|'
            | b'}' => {
                out.push(Tok::Punct(c));
                i += 1;
            }
            b'-' | b'0'..=b'9' => {
                i += 1;
                while i < b.len()
                    && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'.' | b'+' | b'-'))
                {
                    i += 1;
                }
                out.push(Tok::Value);
            }
            c if c == b'_' || c.is_ascii_alphabetic() => {
                let st = i;
                while i < b.len() && (b[i] == b'_' || b[i].is_ascii_alphanumeric()) {
                    i += 1;
                }
                out.push(Tok::Name(&s[st..i]));
            }
            _ => return None,
        }
    }
    Some(out)
}

/// The operation type of each top-level definition; `None` if the document doesn't parse.
fn definitions(toks: &[Tok<'_>]) -> Option<Vec<&'static str>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < toks.len() {
        let kind = match &toks[i] {
            Tok::Punct(b'{') => "query",
            Tok::Name("query") => "query",
            Tok::Name("mutation") => "mutation",
            Tok::Name("subscription") => "subscription",
            Tok::Name("fragment") => "fragment",
            _ => return None,
        };
        if kind != "query" || toks[i] != Tok::Punct(b'{') {
            i += 1;
            // Name, variables, type condition, directives: anything up to the selection set,
            // with parentheses and brackets balanced.
            let mut depth = 0i32;
            loop {
                match toks.get(i)? {
                    Tok::Punct(b'(') | Tok::Punct(b'[') => depth += 1,
                    Tok::Punct(b')') | Tok::Punct(b']') => depth -= 1,
                    Tok::Punct(b'{') if depth == 0 => break,
                    Tok::Punct(b'}') => return None,
                    _ => {}
                }
                if depth < 0 {
                    return None;
                }
                i += 1;
            }
        }
        // The selection set, braces balanced.
        let mut depth = 0i32;
        loop {
            match toks.get(i)? {
                Tok::Punct(b'{') => depth += 1,
                Tok::Punct(b'}') => depth -= 1,
                _ => {}
            }
            i += 1;
            if depth == 0 {
                break;
            }
        }
        out.push(kind);
    }
    (!out.is_empty()).then_some(out)
}

/// Mutation if any top-level operation is a mutation or subscription, or the text can't be
/// lexed or parsed (GATE-GQL-002/003).
// @spec GATE-GQL-002, GATE-GQL-003
pub fn classify(text: &str) -> GraphqlOp {
    match lex(text).as_deref().and_then(definitions) {
        Some(defs)
            if defs.iter().all(|d| matches!(*d, "query" | "fragment"))
                && defs.contains(&"query") =>
        {
            GraphqlOp::Query
        }
        _ => GraphqlOp::Mutation,
    }
}

/// The request's class, combining every operation text; undecodable or oversized bodies are
/// mutations (GATE-BUF-002).
// @spec GATE-BUF-002
pub fn classify_request(req: &Request) -> Option<GraphqlOp> {
    let is_get = req.method.eq_ignore_ascii_case("GET");
    if !is_get && let Some(b) = &req.body_prefix {
        if b.undecodable || !b.complete {
            return Some(GraphqlOp::Mutation);
        }
        // A body with no operation we can read may still carry one.
        if !b.bytes.is_empty() && operation_texts(req).is_none() {
            return Some(GraphqlOp::Mutation);
        }
    }
    let texts = operation_texts(req)?;
    Some(
        if texts.iter().any(|t| classify(t) == GraphqlOp::Mutation) {
            GraphqlOp::Mutation
        } else {
            GraphqlOp::Query
        },
    )
}

/// Top-level fields a mutation may call and still count as routine work on the project's own
/// repositories (GATE-GQL-004, action-gating LLD § Routine writes).
pub const ROUTINE_FIELDS: &[&str] = &[
    "createPullRequest",
    "updatePullRequest",
    "markPullRequestReadyForReview",
    "convertPullRequestToDraft",
    "requestReviews",
    "addPullRequestReview",
    "submitPullRequestReview",
    "addPullRequestReviewComment",
    "addPullRequestReviewThread",
    "addComment",
    "updateIssueComment",
    "createIssue",
    "updateIssue",
    "addLabelsToLabelable",
    "removeLabelsFromLabelable",
    "addAssigneesToAssignable",
    "addReaction",
    "removeReaction",
    "mergePullRequest",
];

/// Whether the mutation merges a pull request: routine only for the session's own pull
/// requests (GATE-GQL-008), which the caller checks.
pub fn merges(fields: &[String]) -> bool {
    fields.iter().any(|f| f == "mergePullRequest")
}

/// Every field is on the routine list, and there is at least one (GATE-GQL-004).
// @spec GATE-GQL-004
pub fn is_routine(fields: &[String]) -> bool {
    !fields.is_empty() && fields.iter().all(|f| ROUTINE_FIELDS.contains(&f.as_str()))
}

/// What a mutation request calls and which node IDs it names (GATE-GQL-005).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutationRefs {
    /// The top-level field names (not aliases), in order.
    pub fields: Vec<String>,
    /// Every node ID named, each once, in first-seen order.
    pub ids: Vec<String>,
}

fn id_key(k: &str) -> bool {
    k == "id" || k == "ids" || k.ends_with("Id") || k.ends_with("Ids")
}

/// Strings under ID keys anywhere in a JSON value; `all` takes every string (an ID position).
fn json_ids(v: &serde_json::Value, all: bool, out: &mut Vec<String>) {
    match v {
        serde_json::Value::String(s) if all => out.push(s.clone()),
        serde_json::Value::Array(a) => a.iter().for_each(|x| json_ids(x, all, out)),
        serde_json::Value::Object(o) => {
            for (k, x) in o {
                json_ids(x, all || id_key(k), out);
            }
        }
        _ => {}
    }
}

struct Walk<'t, 'a> {
    toks: &'t [Tok<'a>],
    i: usize,
    vars: &'t serde_json::Map<String, serde_json::Value>,
    ids: Vec<String>,
}

impl Walk<'_, '_> {
    fn peek(&self) -> Option<&Tok<'_>> {
        self.toks.get(self.i)
    }
    fn punct(&mut self, c: u8) -> Option<()> {
        (self.peek()? == &Tok::Punct(c)).then(|| self.i += 1)
    }
    fn name(&mut self) -> Option<String> {
        match self.peek()? {
            Tok::Name(n) => {
                let n = n.to_string();
                self.i += 1;
                Some(n)
            }
            _ => None,
        }
    }
    /// One argument value; `id` says it sits under an ID key.
    fn value(&mut self, id: bool) -> Option<()> {
        match self.peek()? {
            Tok::Punct(b'$') => {
                self.i += 1;
                let v = self.name()?;
                if let Some(x) = self.vars.get(&v) {
                    json_ids(x, id, &mut self.ids);
                }
            }
            Tok::Str(s) => {
                if id {
                    // An escape could spell an ID differently from what GitHub reads: no guess.
                    if s.contains('\\') {
                        return None;
                    }
                    self.ids.push(s.to_string());
                }
                self.i += 1;
            }
            Tok::Value | Tok::Name(_) => self.i += 1,
            Tok::Punct(b'[') => {
                self.i += 1;
                while self.punct(b']').is_none() {
                    self.value(id)?;
                }
            }
            Tok::Punct(b'{') => {
                self.i += 1;
                while self.punct(b'}').is_none() {
                    let k = self.name()?;
                    self.punct(b':')?;
                    self.value(id_key(&k))?;
                }
            }
            _ => return None,
        }
        Some(())
    }
    /// Skip a balanced `{ … }` selection set.
    fn skip_set(&mut self) -> Option<()> {
        let mut depth = 0i32;
        loop {
            match self.peek()? {
                Tok::Punct(b'{') => depth += 1,
                Tok::Punct(b'}') => depth -= 1,
                _ => {}
            }
            self.i += 1;
            if depth == 0 {
                return Some(());
            }
        }
    }
}

/// The fields and node IDs of a single-document mutation request; `None` when it can't be
/// read with confidence: not JSON with a `query` string, a batch, variables that aren't an
/// object, not exactly mutations, fragments, directives, or a parse error (GATE-GQL-005).
// @spec GATE-GQL-005
pub fn mutation_refs(req: &Request) -> Option<MutationRefs> {
    let body = req.body_prefix.as_ref()?;
    if body.undecodable || !body.complete {
        return None;
    }
    let v: serde_json::Value = serde_json::from_slice(&body.bytes).ok()?;
    let o = v.as_object()?;
    let text = o.get("query")?.as_str()?;
    let empty = serde_json::Map::new();
    let vars = match o.get("variables") {
        None | Some(serde_json::Value::Null) => &empty,
        Some(serde_json::Value::Object(m)) => m,
        Some(_) => return None,
    };
    let toks = lex(text)?;
    let mut w = Walk {
        toks: &toks,
        i: 0,
        vars,
        ids: vec![],
    };
    let mut fields = vec![];
    while w.i < toks.len() {
        if w.name()? != "mutation" {
            return None;
        }
        if matches!(w.peek()?, Tok::Name(_)) {
            w.i += 1;
        }
        // Variable definitions: a variable whose type is ID is an ID wherever it is used.
        if w.punct(b'(').is_some() {
            while w.punct(b')').is_none() {
                w.punct(b'$')?;
                let var = w.name()?;
                w.punct(b':')?;
                let mut ty = None;
                while !matches!(
                    w.peek()?,
                    Tok::Punct(b'$') | Tok::Punct(b')') | Tok::Punct(b'=')
                ) {
                    if let Tok::Name(n) = w.peek()? {
                        ty = Some(n.to_string());
                    }
                    w.i += 1;
                }
                if w.punct(b'=').is_some() {
                    w.value(false)?;
                }
                if ty.as_deref() == Some("ID")
                    && let Some(x) = vars.get(&var)
                {
                    json_ids(x, true, &mut w.ids);
                }
            }
        }
        w.punct(b'{')?;
        while w.punct(b'}').is_none() {
            let mut f = w.name()?;
            if w.punct(b':').is_some() {
                f = w.name()?;
            }
            if w.punct(b'(').is_some() {
                while w.punct(b')').is_none() {
                    let k = w.name()?;
                    w.punct(b':')?;
                    w.value(id_key(&k))?;
                }
            }
            if matches!(w.peek()?, Tok::Punct(b'{')) {
                w.skip_set()?;
            }
            fields.push(f);
        }
    }
    let mut ids: Vec<String> = vec![];
    for id in w.ids {
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    Some(MutationRefs { fields, ids })
}
