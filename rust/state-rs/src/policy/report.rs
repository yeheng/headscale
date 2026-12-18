//! \`report.go\`: a refused policy as data, with the place of each problem.
//!
//! [explain] is \`Explain\`: every problem of a refusal with its line and column
//! in the policy text, and every failed assertion of \`tests\`/\`sshTests\` at its
//! entry. The steps that wrap an error and the words of the decoder are left
//! out; the messages are sentences for a person. [policy_invalid] renders an
//! [Explanation] as the CLI and API v0 print it.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::ops::Range;

use crate::policy::hujson::{self, Kind, Node, Value};
use crate::policy::validate::NameKind;

/// \`ErrPolicyEmpty\` (\`policy.go:37\`).
pub const ERR_POLICY_EMPTY: &str = "policy is empty, use \"{}\" to allow all";
/// \`ErrPolicyNotObject\` (\`policy.go:41\`).
pub const ERR_POLICY_NOT_OBJECT: &str = "the policy must be an object, such as {}";
/// \`ErrPolicyNUL\` (\`policy.go:45\`).
pub const ERR_POLICY_NUL: &str =
    "the text has a NUL byte, which a policy cannot hold; remove it";

/// The JSON name of the \`tests\` block.
pub const TESTS_BLOCK: &str = "tests";
/// The JSON name of the \`sshTests\` block.
pub const SSH_TESTS_BLOCK: &str = "sshTests";

/// \`maxExplained\` (\`report.go:65\`), \`maxTestFailureLines\`.
pub const MAX_EXPLAINED: usize = 100;

/// \`PolicyError\` (\`report.go:23\`): one problem of a policy with its place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyError {
    /// The sentence for a person.
    pub message: String,
    /// The line, from 1; 0 when the problem has no place.
    pub line: i64,
    /// The column, from 1; 0 when the problem has no place.
    pub column: i64,
}

/// \`FailedTest\` (\`report.go:29\`): one assertion that did not hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailedTest {
    /// \`acl\` or \`ssh\`.
    pub kind: String,
    /// Position of the entry in its list, from 0.
    pub index: usize,
    /// The source alias as written.
    pub src: String,
    /// The destination as written.
    pub dst: String,
    /// The SSH login user; \`""\` for ACL.
    pub user: String,
    /// \`accept\`, \`deny\` or \`check\`.
    pub want: String,
    /// What the assertion got.
    pub got: String,
    /// The line of the entry, from 1; 0 when unplaced.
    pub line: i64,
    /// The column of the entry, from 1; 0 when unplaced.
    pub column: i64,
}

/// \`Explanation\` (\`report.go:45\`): a refused policy as data.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Explanation {
    /// The problems, at most [MAX_EXPLAINED].
    pub errors: Vec<PolicyError>,
    /// How many problems there are in all.
    pub error_count: usize,
    /// The failed assertions, at most [MAX_EXPLAINED].
    pub failed_tests: Vec<FailedTest>,
    /// How many failed assertions there are in all.
    pub failed_test_count: usize,
    /// How many \`tests\`/\`sshTests\` entries did not run.
    pub tests_not_run: usize,
}

/// One assertion of a \`tests\` or \`sshTests\` run that did not hold, before
/// [explain] places it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailedTestData {
    /// \`acl\` or \`ssh\`.
    pub kind: &'static str,
    /// The entry's index in its list.
    pub index: usize,
    /// The source label.
    pub src: String,
    /// The destination.
    pub dst: String,
    /// The SSH login user; \`""\` for ACL.
    pub user: String,
    /// The expected outcome.
    pub want: &'static str,
    /// The got outcome.
    pub got: &'static str,
}

/// An entry of \`tests\` or \`sshTests\` that could not be run (\`testError\`,
/// \`report.go:585\`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestErrorData {
    /// \`tests\` or \`sshTests\`.
    pub block: &'static str,
    /// The entry's index.
    pub index: usize,
    /// The sentence.
    pub message: String,
}

/// A refusal of a policy as a tree: what a person reads ([Display]) and what
/// [explain] reads apart.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// A sentence with no place of its own.
    Plain {
        /// The sentence.
        message: String,
    },
    /// \`ErrPolicyEmpty\`.
    Empty,
    /// \`ErrPolicyNotObject\`, placed at the value.
    NotObject {
        /// Line of the value.
        line: i64,
        /// Column of the value.
        column: i64,
    },
    /// \`ErrPolicyNUL\`, placed at the byte.
    Nul {
        /// Line of the byte.
        line: i64,
        /// Column of the byte.
        column: i64,
    },
    /// A host, tag or group the policy names but does not define.
    Undefined {
        /// What kind of name it is.
        what: NameKind,
        /// The name, unquoted.
        name: String,
        /// The original sentence, as the older APIs print it.
        message: String,
    },
    /// A problem placed at its line and column in the text.
    Placed {
        /// The sentence [explain] answers.
        message: String,
        /// The sentence the older APIs print.
        display: String,
        /// Line, from 1.
        line: i64,
        /// Column, from 1.
        column: i64,
    },
    /// \`contextError\`: a step of the write where the error arose.
    Context {
        /// The step's name.
        context: String,
        /// The error it wraps.
        inner: Box<Failure>,
        /// Whether the step refuses the policy before its tests run.
        before_tests: bool,
    },
    /// A transparent wrapper (\`fmt.Errorf("%...: %w")\`).
    Wrapped {
        /// The wrapped error's full sentence.
        display: String,
        /// The error it wraps.
        inner: Box<Failure>,
    },
    /// \`testEntryError\`: a test entry whose shape is refused before it runs.
    TestEntry {
        /// \`tests\` or \`sshTests\`.
        block: &'static str,
        /// The entry's index.
        index: usize,
        /// The assertion (\`accept "dst"\`) or \`""\` for the entry.
        what: String,
        /// The inner error.
        inner: Box<Failure>,
    },
    /// \`multierr.Error\`: several errors together.
    Multiple {
        /// The errors, in order.
        children: Vec<Failure>,
    },
    /// \`TestsFailedError\`: a failed \`tests\` or \`sshTests\` run.
    TestsFailed {
        /// The failed assertions.
        failed: Vec<FailedTestData>,
        /// The entries that could not be run.
        unevaluated: Vec<TestErrorData>,
        /// The rendered breakdown as \`test(s) failed:\n...\`.
        display: String,
    },
    /// The sentinel beside a list of shape errors of one test block:
    /// \`test(s) failed:\n<inner>\`.
    TestsBlock {
        /// \`tests\` or \`sshTests\`.
        block: &'static str,
        /// The aggregated entries.
        inner: Box<Failure>,
    },
    /// \`ambiguousUserError\`: a user token matching more than one user.
    Ambiguous {
        /// The token.
        token: String,
        /// The users: ID and name, in the original's order.
        users: Vec<(u64, String)>,
        /// The sentence the older APIs print.
        display: String,
    },
}

impl Failure {
    /// A plain sentence with no place.
    #[must_use]
    pub fn plain(message: impl Into<String>) -> Self {
        Self::Plain {
            message: message.into(),
        }
    }

    /// An undefined host, tag or group, keeping the original sentence for the
    /// older APIs.
    #[must_use]
    pub fn undefined(
        what: NameKind,
        name: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self::Undefined {
            what,
            name: name.into(),
            message: message.into(),
        }
    }

    /// A placed problem.
    #[must_use]
    pub fn placed(
        message: impl Into<String>,
        display: impl Into<String>,
        line: i64,
        column: i64,
    ) -> Self {
        Self::Placed {
            message: message.into(),
            display: display.into(),
            line,
            column,
        }
    }

    /// A wrapper adding context to one error.
    #[must_use]
    pub fn context(
        context: impl Into<String>,
        inner: Self,
        before_tests: bool,
    ) -> Self {
        Self::Context {
            context: context.into(),
            inner: Box::new(inner),
            before_tests,
        }
    }

    /// A transparent wrapper: \`display: inner\`.
    #[must_use]
    pub fn wrapped(display: impl Into<String>, inner: Self) -> Self {
        Self::Wrapped {
            display: display.into(),
            inner: Box::new(inner),
        }
    }

    /// Computes \`display: inner\` from the inner error's sentence.
    #[must_use]
    pub fn wrap(prefix: &str, inner: Self) -> Self {
        let display = format!("{prefix}: {inner}");
        Self::Wrapped {
            display,
            inner: Box::new(inner),
        }
    }

    /// A test entry whose shape is refused.
    #[must_use]
    pub fn test_entry(
        block: &'static str,
        index: usize,
        what: impl Into<String>,
        inner: Self,
    ) -> Self {
        Self::TestEntry {
            block,
            index,
            what: what.into(),
            inner: Box::new(inner),
        }
    }

    /// The sentinel of a test block around its entries.
    #[must_use]
    pub fn tests_block(block: &'static str, inner: Self) -> Self {
        Self::TestsBlock {
            block,
            inner: Box::new(inner),
        }
    }

    /// \`multierr.New\`: nil errors dropped, [Failure::Multiple] flattened, one
    /// error returned as itself, more joined.
    #[must_use]
    pub fn multiple(children: Vec<Self>) -> Option<Self> {
        let mut flat = Vec::new();

        for child in children {
            match child {
                Self::Multiple { children } => flat.extend(children),
                other => flat.push(other),
            }
        }

        match flat.len() {
            0 => None,
            1 => flat.into_iter().next(),
            _ => Some(Self::Multiple { children: flat }),
        }
    }

    /// \`ambiguousUserError.explain()\` (\`report.go:766\`).
    #[must_use]
    pub fn ambiguous_message(token: &str, users: &[(u64, String)]) -> String {
        let names: Vec<String> = users
            .iter()
            .map(|(id, name)| format!("{id} ({name})"))
            .collect();

        format!(
            "{} matches more than one user, so it matches none: {}; give the users different names or emails, or name one by its provider identifier",
            go_quote(token),
            names.join(", ")
        )
    }

    /// Whether [explain] reads this error, or an error it wraps, apart.
    #[must_use]
    pub fn is_explained(&self) -> bool {
        match self {
            Self::Plain { .. }
            | Self::Empty
            | Self::Undefined { .. } => false,
            Self::NotObject { .. }
            | Self::Nul { .. }
            | Self::Placed { .. }
            | Self::TestEntry { .. }
            | Self::Multiple { .. }
            | Self::TestsFailed { .. }
            | Self::TestsBlock { .. }
            | Self::Ambiguous { .. } => true,
            Self::Context { inner, .. } | Self::Wrapped { inner, .. } => {
                inner.is_explained()
            }
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain { message } => f.write_str(message),
            Self::Empty => f.write_str(ERR_POLICY_EMPTY),
            Self::NotObject { .. } => f.write_str(ERR_POLICY_NOT_OBJECT),
            Self::Nul { .. } => f.write_str(ERR_POLICY_NUL),
            Self::Undefined { message, .. } => f.write_str(message),
            Self::Placed { display, .. } => f.write_str(display),
            Self::Context {
                context, inner, ..
            } => write!(f, "{context}: {inner}"),
            Self::Wrapped { display, .. } => f.write_str(display),
            Self::TestEntry {
                block,
                index,
                what,
                inner,
            } => {
                if *block == SSH_TESTS_BLOCK {
                    write!(f, "sshTest {index}: {inner}")
                } else if what.is_empty() {
                    write!(f, "test {index}: {inner}")
                } else {
                    write!(f, "test {index}, {what}: {inner}")
                }
            }
            Self::Multiple { children } => {
                f.write_str("multiple errors:")?;

                for child in children {
                    write!(f, "\n\t{child}")?;
                }

                Ok(())
            }
            Self::TestsFailed { display, .. } => f.write_str(display),
            Self::TestsBlock { inner, .. } => write!(f, "test(s) failed:\n{inner}"),
            Self::Ambiguous { display, .. } => f.write_str(display),
        }
    }
}

impl std::error::Error for Failure {}

/// The AST of a policy as the decoder reads it: each value at its path by the
/// JSON names of the fields, in the order of the text, with the type the
/// decoder reads it into and the list it is an element of.
struct PolicyText<'a> {
    b: &'a [u8],
    values: Vec<TextValue>,
}

struct TextValue {
    path: Vec<String>,
    start: usize,
    kind: Kind,
    literal: Option<Range<usize>>,
    array_len: Option<usize>,
    list: Option<Ty>,
}

type Asked = HashMap<Ty, HashMap<String, (String, Ty)>>;

impl<'a> PolicyText<'a> {
    fn read(b: &'a [u8]) -> Self {
        let mut pt = Self {
            b,
            values: Vec::new(),
        };

        let Ok(ast) = hujson::parse(b) else {
            return pt;
        };

        let mut asked = Asked::new();

        walk(&mut pt, &mut asked, &ast, Ty::Policy, None, &[]);

        pt
    }

    fn at(&self, path: &[&str]) -> Option<&TextValue> {
        self.values.iter().find(|tv| {
            tv.path.len() == path.len()
                && tv.path.iter().zip(path).all(|(a, b)| a == b)
        })
    }

    fn line_column(&self, offset: usize) -> (i64, i64) {
        line_column(self.b, offset)
    }

    fn place(&self, path: &[&str]) -> (i64, i64) {
        self.at(path).map_or((0, 0), |tv| self.line_column(tv.start))
    }

    fn name_place(&self, what: &str, name: &str, mut n: usize) -> (i64, i64) {
        let refs: &[&str] = match what {
            "host" => HOST_REFS,
            "tag" => TAG_REFS,
            "group" => GROUP_REFS,
            "user" => USER_REFS,
            TESTS_BLOCK => &["tests/*"],
            SSH_TESTS_BLOCK => &["sshTests/*"],
            _ => &[],
        };

        let mut pos = (0, 0);

        for tv in &self.values {
            let Some(range) = &tv.literal else {
                continue;
            };

            if tv.kind != Kind::String {
                continue;
            }

            if !refs.iter().any(|r| path_is(&tv.path, r)) {
                continue;
            }

            let Some(list) = tv.list else {
                continue;
            };

            let bytes = &self.b[range.clone()];

            if let Some(named) = decoded_name(list, bytes)
                && named == name
            {
                pos = self.line_column(tv.start);

                if n == 0 {
                    break;
                }

                n -= 1;
            }
        }

        pos
    }
}

fn walk<'a>(
    pt: &mut PolicyText<'a>,
    asked: &mut Asked,
    node: &Node<'a>,
    ty: Ty,
    list: Option<Ty>,
    path: &[String],
) {
    let kind = node.kind();
    let literal = match &node.value {
        Value::Literal(_) => Some(node.start..node.end),
        _ => None,
    };
    let array_len = match &node.value {
        Value::Array(array) => Some(array.elements.len()),
        _ => None,
    };

    pt.values.push(TextValue {
        path: path.to_vec(),
        start: node.start,
        kind,
        literal,
        array_len,
        list,
    });

    match &node.value {
        Value::Object(object) => {
            for member in &object.members {
                let key = match &member.name.value {
                    Value::Literal(lit) => lit.as_text().unwrap_or_default(),
                    _ => String::new(),
                };

                let (name, field_ty) = if let Some(fields) = ty.struct_fields()
                {
                    let cache = asked.entry(ty).or_default();

                    if let Some(found) = cache.get(&key) {
                        found.clone()
                    } else {
                        let folded = fold_name(&key);
                        let found = fields
                            .iter()
                            .find(|(field, _)| fold_name(field) == folded)
                            .map_or_else(
                                || (key.clone(), Ty::None),
                                |(field, ft)| ((*field).to_owned(), *ft),
                            );
                        cache.insert(key.clone(), found.clone());
                        found
                    }
                } else if let Some(elem) = ty.map_elem() {
                    (key.clone(), elem)
                } else {
                    (key.clone(), Ty::None)
                };

                let mut next = path.to_vec();
                next.push(name);

                walk(pt, asked, &member.value, field_ty, None, &next);
            }
        }
        Value::Array(array) => {
            let elem = ty.elem().unwrap_or(Ty::None);

            for (index, child) in array.elements.iter().enumerate() {
                let mut next = path.to_vec();
                next.push(index.to_string());

                walk(pt, asked, child, elem, Some(ty), &next);
            }
        }
        Value::Literal(_) => {}
    }
}

/// Where [Failure] places each kind of undefined name (\`report.go:284\`).
const HOST_REFS: &[&str] = &[
    "acls/*/src/*",
    "acls/*/dst/*",
    "grants/*/src/*",
    "grants/*/dst/*",
    "nodeAttrs/*/target/*",
];
/// \`tagRefs\` (\`report.go:286\`).
const TAG_REFS: &[&str] = &[
    "acls/*/src/*",
    "acls/*/dst/*",
    "grants/*/src/*",
    "grants/*/dst/*",
    "nodeAttrs/*/target/*",
    "ssh/*/src/*",
    "ssh/*/dst/*",
    "autoApprovers/routes/*/*",
    "autoApprovers/exitNode/*",
];
/// \`groupRefs\` (\`report.go:287\`).
const GROUP_REFS: &[&str] = &[
    "acls/*/src/*",
    "acls/*/dst/*",
    "grants/*/src/*",
    "grants/*/dst/*",
    "nodeAttrs/*/target/*",
    "ssh/*/src/*",
    "tagOwners/*/*",
    "autoApprovers/routes/*/*",
    "autoApprovers/exitNode/*",
];
/// \`userRefs\` (\`report.go:288\`).
const USER_REFS: &[&str] = &[
    "acls/*/src/*",
    "acls/*/dst/*",
    "grants/*/src/*",
    "grants/*/dst/*",
    "nodeAttrs/*/target/*",
    "ssh/*/src/*",
    "ssh/*/dst/*",
    "autoApprovers/routes/*/*",
    "autoApprovers/exitNode/*",
    "tagOwners/*/*",
    "groups/*/*",
];

/// \`lineColumn\` (\`report.go:272\`).
#[must_use]
pub fn line_column(b: &[u8], n: usize) -> (i64, i64) {
    let n = n.min(b.len());
    let prefix = &b[..n];
    let line = 1 + prefix.iter().filter(|byte| **byte == b'\n').count();
    let column =
        1 + n - prefix.iter().rposition(|byte| *byte == b'\n').map_or(0, |i| i + 1);
    (
        i64::try_from(line).unwrap_or(i64::MAX),
        i64::try_from(column).unwrap_or(i64::MAX),
    )
}

/// \`pathIs\` (\`report.go:525\`): the path matches the ref, whose \`*\` is any
/// segment.
fn path_is(path: &[String], reference: &str) -> bool {
    let segs: Vec<&str> = reference.split('/').collect();

    if segs.len() != path.len() {
        return false;
    }

    segs.iter()
        .zip(path)
        .all(|(seg, item)| *seg == "*" || *seg == item)
}

/// The place an entry of a test block has: \`place(block, index)\`.
fn entry_place<'a>(
    pt: &mut Option<PolicyText<'a>>,
    b: &'a [u8],
    block: &str,
    index: usize,
) -> (i64, i64) {
    let pt = pt.get_or_insert_with(|| PolicyText::read(b));
    let index = index.to_string();

    pt.place(&[block, index.as_str()])
}

struct VisitState {
    problems: Vec<PolicyError>,
    failed: Vec<FailedTest>,
    not_run: bool,
    ambiguous: HashSet<String>,
    uses: HashMap<String, usize>,
}

fn visit<'a>(
    err: &Failure,
    b: &'a [u8],
    pt: &mut Option<PolicyText<'a>>,
    state: &mut VisitState,
) {
    match err {
        Failure::TestsFailed {
            failed: failed_data,
            unevaluated,
            ..
        } => {
            for f in failed_data {
                let block = if f.kind == "ssh" {
                    SSH_TESTS_BLOCK
                } else {
                    TESTS_BLOCK
                };
                let (line, column) = entry_place(pt, b, block, f.index);

                state.failed.push(FailedTest {
                    kind: f.kind.to_owned(),
                    index: f.index,
                    src: f.src.clone(),
                    dst: f.dst.clone(),
                    user: f.user.clone(),
                    want: f.want.to_owned(),
                    got: f.got.to_owned(),
                    line,
                    column,
                });
            }

            for te in unevaluated {
                let (line, column) =
                    entry_place(pt, b, te.block, te.index);

                state.problems.push(PolicyError {
                    message: format!(
                        "{}[{}]: {}",
                        te.block, te.index, te.message
                    ),
                    line,
                    column,
                });
            }
        }
        Failure::Ambiguous { token, users, .. } => {
            if state.ambiguous.insert(token.clone()) {
                let (message, line, column) = {
                    let pt = pt.get_or_insert_with(|| PolicyText::read(b));
                    let (line, column) = pt.name_place("user", token, 0);

                    (Failure::ambiguous_message(token, users), line, column)
                };

                state.problems.push(PolicyError {
                    message,
                    line,
                    column,
                });
            }
        }
        Failure::Context {
            inner,
            before_tests,
            ..
        } => {
            state.not_run = state.not_run || *before_tests;
            visit(inner, b, pt, state);
        }
        Failure::TestEntry {
            block,
            index,
            what,
            inner,
        } => {
            let mut message = inner.to_string();

            if !what.is_empty() {
                message = format!("{what}: {message}");
            }

            let (line, column) = entry_place(pt, b, block, *index);

            state.problems.push(PolicyError {
                message: format!("{block}[{index}]: {message}"),
                line,
                column,
            });
        }
        Failure::TestsBlock { inner, .. } => {
            visit(inner, b, pt, state);
        }
        Failure::Placed {
            message,
            line,
            column,
            ..
        } => {
            state.problems.push(PolicyError {
                message: message.clone(),
                line: *line,
                column: *column,
            });
        }
        Failure::NotObject { line, column } => {
            state.problems.push(PolicyError {
                message: ERR_POLICY_NOT_OBJECT.to_owned(),
                line: *line,
                column: *column,
            });
        }
        Failure::Nul { line, column } => {
            state.problems.push(PolicyError {
                message: ERR_POLICY_NUL.to_owned(),
                line: *line,
                column: *column,
            });
        }
        Failure::Empty => {
            state.problems.push(PolicyError {
                message: ERR_POLICY_EMPTY.to_owned(),
                line: 0,
                column: 0,
            });
        }
        Failure::Multiple { children } => {
            for child in children {
                visit(child, b, pt, state);
            }
        }
        Failure::Undefined { what, name, .. } => {
            let count = state.uses.get(name).copied().unwrap_or(0);
            let (line, column) = {
                let pt = pt.get_or_insert_with(|| PolicyText::read(b));
                pt.name_place(what.as_str(), name, count)
            };
            state.uses.insert(name.clone(), count + 1);

            state.problems.push(PolicyError {
                message: format!(
                    "unknown {} {}",
                    what.as_str(),
                    go_quote(name)
                ),
                line,
                column,
            });
        }
        Failure::Wrapped { display, inner } => {
            if inner.is_explained() {
                visit(inner, b, pt, state);

                return;
            }

            if let Some((what, name)) = find_undefined(inner) {
                let count = state.uses.get(&name).copied().unwrap_or(0);
                let (line, column) = {
                    let pt = pt.get_or_insert_with(|| PolicyText::read(b));
                    pt.name_place(what.as_str(), &name, count)
                };
                state.uses.insert(name.clone(), count + 1);

                state.problems.push(PolicyError {
                    message: format!(
                        "unknown {} {}",
                        what.as_str(),
                        go_quote(&name)
                    ),
                    line,
                    column,
                });

                return;
            }

            state.problems.push(PolicyError {
                message: display.clone(),
                line: 0,
                column: 0,
            });
        }
        Failure::Plain { message } => {
            state.problems.push(PolicyError {
                message: message.clone(),
                line: 0,
                column: 0,
            });
        }
    }
}

/// \`Explain\` (\`report.go:73\`): \`err\`, which refused the policy \`b\`, as data.
#[must_use]
pub fn explain(b: &[u8], err: Option<&Failure>) -> Explanation {
    let Some(err) = err else {
        return Explanation::default();
    };

    // A blank text is refused by the parser before it is seen as empty; it
    // reads as the empty policy does.
    if trim_space_is_empty(b) {
        return Explanation {
            errors: vec![PolicyError {
                message: ERR_POLICY_EMPTY.to_owned(),
                line: 0,
                column: 0,
            }],
            error_count: 1,
            ..Explanation::default()
        };
    }

    let mut pt: Option<PolicyText<'_>> = None;
    let mut state = VisitState {
        problems: Vec::new(),
        failed: Vec::new(),
        not_run: is_not_run_sentinel(err),
        ambiguous: HashSet::new(),
        uses: HashMap::new(),
    };

    visit(err, b, &mut pt, &mut state);

    let mut skipped = 0;

    if state.not_run {
        let pt = pt.get_or_insert_with(|| PolicyText::read(b));

        for block in [TESTS_BLOCK, SSH_TESTS_BLOCK] {
            if let Some(tv) = pt.at(&[block])
                && tv.kind == Kind::Array
            {
                skipped += tv.array_len.unwrap_or(0);
            }
        }
    }

    Explanation {
        errors: state.problems.iter().take(MAX_EXPLAINED).cloned().collect(),
        error_count: state.problems.len(),
        failed_tests: state.failed.iter().take(MAX_EXPLAINED).cloned().collect(),
        failed_test_count: state.failed.len(),
        tests_not_run: skipped,
    }
}

/// Whether \`err\` is or wraps one of the three text sentinels, which refuse the
/// policy before its tests run (\`report.go:78\`).
#[must_use]
pub fn is_not_run_sentinel(err: &Failure) -> bool {
    match err {
        Failure::Empty | Failure::NotObject { .. } | Failure::Nul { .. } => true,
        Failure::Context { inner, .. } | Failure::Wrapped { inner, .. } => {
            is_not_run_sentinel(inner)
        }
        _ => false,
    }
}

/// The undefined name a chain of wrappers carries, if any.
fn find_undefined(err: &Failure) -> Option<(NameKind, String)> {
    match err {
        Failure::Undefined { what, name, .. } => Some((*what, name.clone())),
        Failure::Context { inner, .. } | Failure::Wrapped { inner, .. } => {
            find_undefined(inner)
        }
        _ => None,
    }
}

/// \`bytes.TrimSpace(b)\` is empty.
fn trim_space_is_empty(b: &[u8]) -> bool {
    if let Ok(text) = std::str::from_utf8(b) {
        return text.trim().is_empty();
    }

    b.iter().all(u8::is_ascii_whitespace)
}

/// \`table.Visible(s, "")\` (\`cmdline/table/table.go:362\`).
#[must_use]
pub fn visible(s: &str) -> String {
    fn hidden(c: char) -> bool {
        let code = c as u32;
        c.is_control()
            || code == 0x061c
            || code == 0x200e
            || code == 0x200f
            || (0x202a..=0x202e).contains(&code)
            || (0x2066..=0x2069).contains(&code)
    }

    let escaped = |c: char| hidden(c) || c == '\\';

    if !s.chars().any(escaped) {
        return s.to_owned();
    }

    let mut out = String::with_capacity(s.len());

    for c in s.chars() {
        if !escaped(c) {
            out.push(c);
        } else if c == '\\' {
            out.push_str("\\\\");
        } else if (c as u32) <= 0xff {
            let _ = fmt::Write::write_fmt(
                &mut out,
                format_args!("\\x{:02x}", c as u32),
            );
        } else {
            let _ = fmt::Write::write_fmt(
                &mut out,
                format_args!("\\u{:04x}", c as u32),
            );
        }
    }

    out
}

/// \`table.Count(n, noun)\` (\`cmdline/table/table.go:454\`).
#[must_use]
pub fn count(n: usize, noun: &str) -> String {
    if n == 1 {
        format!("1 {noun}")
    } else {
        format!("{n} {noun}s")
    }
}

/// \`policyInvalid\` (\`cmd/headscale/cli/command/problem.go:285\`): the sentence
/// of \`policy_invalid\` for an explanation. \`kept\` is a reload, which leaves
/// the old policy in force.
#[must_use]
pub fn policy_invalid(explanation: &Explanation, kept: bool) -> String {
    struct Entry {
        line: i64,
        column: i64,
        text: String,
    }

    fn add(
        entries: &mut Vec<Entry>,
        line: i64,
        column: i64,
        placed: String,
        unplaced: String,
    ) {
        if line <= 0 {
            entries.push(Entry {
                line: i64::MAX,
                column: 0,
                text: unplaced,
            });
        } else {
            entries.push(Entry {
                line,
                column,
                text: format!("line {line}, column {column}: {placed}"),
            });
        }
    }

    let mut entries: Vec<Entry> = Vec::new();

    for e in &explanation.errors {
        add(
            &mut entries,
            e.line,
            e.column,
            e.message.clone(),
            e.message.clone(),
        );
    }

    for f in &explanation.failed_tests {
        let (test, block) = if f.kind == "ssh" {
            ("SSH test ", SSH_TESTS_BLOCK)
        } else {
            ("test ", TESTS_BLOCK)
        };

        let mut said = format!("{} -> {}", f.src, f.dst);

        if f.kind == "ssh" {
            said.push_str(" as ");
            said.push_str(&f.user);
        }

        said.push_str(&format!(": expected {}, got {}", f.want, f.got));

        add(
            &mut entries,
            f.line,
            f.column,
            format!("{test}{said}"),
            format!("{block}[{}]: {said}", f.index),
        );
    }

    entries.sort_by_key(|e| (e.line, e.column));

    let mut s = String::from("the policy is not valid.");

    if kept {
        s.push_str(" The old policy is still in use.");
    }

    for e in &entries {
        s.push_str("\n  ");
        s.push_str(&visible(&e.text));
    }

    let more = |s: &mut String, all: usize, shown: usize, what: &str| {
        if all > shown {
            s.push_str(&format!(
                "\n  {} in all; the first {} are shown.",
                count(all, what),
                shown
            ));
        }
    };

    more(
        &mut s,
        explanation.error_count,
        explanation.errors.len(),
        "problem",
    );
    more(
        &mut s,
        explanation.failed_test_count,
        explanation.failed_tests.len(),
        "failed test",
    );

    if explanation.tests_not_run > 0 {
        s.push_str(&format!(
            "\n  {} did not run, because of the problems above.",
            count(explanation.tests_not_run, "test")
        ));
    }

    s
}

/// Go's \`strconv.Quote\` for a string, as \`%q\` formats one.
#[must_use]
pub fn go_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');

    for c in s.chars() {
        escape_rune(&mut out, c, '"');
    }

    out.push('"');
    out
}

/// Go's \`strconv.QuoteRune\` for a single rune.
#[must_use]
pub fn go_quote_rune(c: char) -> String {
    let mut out = String::new();
    out.push('\'');
    escape_rune(&mut out, c, '\'');
    out.push('\'');
    out
}

/// Appends one rune escaped as Go's \`strconv\` does with \`quote\`.
fn escape_rune(out: &mut String, c: char, quote: char) {
    match c {
        '\x07' => out.push_str("\\a"),
        '\x08' => out.push_str("\\b"),
        '\x0c' => out.push_str("\\f"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        '\x0b' => out.push_str("\\v"),
        '\\' => out.push_str("\\\\"),
        c if c == quote => {
            out.push('\\');
            out.push(quote);
        }
        c if go_is_print(c) => out.push(c),
        c if (c as u32) < 0x100 => {
            let _ = fmt::Write::write_fmt(
                out,
                format_args!("\\x{:02x}", c as u32),
            );
        }
        c if (c as u32) < 0x1_0000 => {
            let _ = fmt::Write::write_fmt(
                out,
                format_args!("\\u{:04x}", c as u32),
            );
        }
        c => {
            let _ = fmt::Write::write_fmt(
                out,
                format_args!("\\U{:08x}", c as u32),
            );
        }
    }
}

/// Go's \`unicode.IsPrint\` (categories L, M, N, P, S and ASCII space).
#[must_use]
pub fn go_is_print(c: char) -> bool {
    if c == ' ' {
        return true;
    }

    if c.is_ascii() {
        return ('!'..='~').contains(&c);
    }

    let code = c as u32;

    if c.is_control() || c.is_whitespace() {
        return false;
    }

    // Format characters (Cf) and the common invisible marks.
    if matches!(
        code,
        0x00ad
            | 0x0600..=0x0605
            | 0x061c
            | 0x06dd
            | 0x070f
            | 0x0890..=0x0891
            | 0x08e2
            | 0x180e
            | 0x200b..=0x200f
            | 0x202a..=0x202e
            | 0x2060..=0x2064
            | 0x2066..=0x206f
            | 0xfeff
            | 0xfff9..=0xfffb
            | 0x110bd
            | 0x110cd
            | 0x13430..=0x1343f
            | 0x1bca0..=0x1bca3
            | 0x1d173..=0x1d17a
            | 0xe0001
            | 0xe0020..=0xe007f
    ) {
        return false;
    }

    // Private use areas.
    if matches!(
        code,
        0xe000..=0xf8ff | 0xf0000..=0xffffd | 0x100000..=0x10fffd
    ) {
        return false;
    }

    true
}

/// Go's \`time.Duration.String()\` (\`time/time.go\`).
#[must_use]
pub fn go_duration(ns: i64) -> String {
    if ns == 0 {
        return String::from("0s");
    }

    let neg = ns < 0;
    let u = ns.unsigned_abs();

    if u < 1_000_000_000 {
        let (unit, prec) = if u < 1_000 {
            ("ns", 0u32)
        } else if u < 1_000_000 {
            ("µs", 3u32)
        } else {
            ("ms", 6u32)
        };

        let scale = 10u64.pow(prec);
        let int = u / scale;
        let frac = u % scale;
        let mut frac_str = format!("{frac:0width$}", width = prec as usize);

        while frac_str.ends_with('0') {
            frac_str.pop();
        }

        let sign = if neg { "-" } else { "" };

        if frac_str.is_empty() {
            return format!("{sign}{int}{unit}");
        }

        return format!("{sign}{int}.{frac_str}{unit}");
    }

    let total_secs = u / 1_000_000_000;
    let frac = u % 1_000_000_000;
    let mut frac_str = format!("{frac:09}");

    while frac_str.ends_with('0') {
        frac_str.pop();
    }

    let hours = total_secs / 3600;
    let mins = (total_secs % 3600) / 60;
    let secs = total_secs % 60;

    let mut s = String::new();

    if neg {
        s.push('-');
    }

    if hours > 0 {
        s.push_str(&format!("{hours}h{mins}m{secs}"));
    } else if mins > 0 {
        s.push_str(&format!("{mins}m{secs}"));
    } else {
        s.push_str(&secs.to_string());
    }

    if !frac_str.is_empty() {
        s.push('.');
        s.push_str(&frac_str);
    }

    s.push('s');
    s
}

/// The list type of a value, as far as [decodedName] needs it: the type of the
/// slice the value is an element of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Ty {
    None,
    Policy,
    Struct(StructKind),
    Scalar,
    Acls,
    Grants,
    NodeAttrs,
    Sshs,
    Tests,
    SshTests,
    Aliases,
    AliasWithPortsSlice,
    Owners,
    AutoApprovers,
    SshSrcAliases,
    SshDstAliases,
    SshUsers,
    SshTestDestinations,
    Usernames,
    Tags,
    Prefixes,
    Strings,
    ProtocolPorts,
    DerpNodes,
    Groups,
    Hosts,
    TagOwners,
    RoutesMap,
    DerpRegionScoreMap,
    DerpRegionsMap,
    GrantApp,
    DerpMap,
    DerpRegion,
    DerpNode,
    DerpHomeParams,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum StructKind {
    Acl,
    Grant,
    NodeAttrGrant,
    Ssh,
    PolicyTest,
    SshPolicyTest,
    AutoApproverPolicy,
}

impl Ty {
    fn elem(self) -> Option<Ty> {
        match self {
            Self::Acls => Some(Self::Struct(StructKind::Acl)),
            Self::Grants => Some(Self::Struct(StructKind::Grant)),
            Self::NodeAttrs => Some(Self::Struct(StructKind::NodeAttrGrant)),
            Self::Sshs => Some(Self::Struct(StructKind::Ssh)),
            Self::Tests => Some(Self::Struct(StructKind::PolicyTest)),
            Self::SshTests => Some(Self::Struct(StructKind::SshPolicyTest)),
            Self::Aliases
            | Self::AliasWithPortsSlice
            | Self::Owners
            | Self::AutoApprovers
            | Self::SshSrcAliases
            | Self::SshDstAliases
            | Self::SshUsers
            | Self::SshTestDestinations
            | Self::Usernames
            | Self::Tags
            | Self::Prefixes
            | Self::Strings
            | Self::ProtocolPorts => Some(Self::Scalar),
            Self::DerpNodes => Some(Self::DerpNode),
            _ => None,
        }
    }

    fn map_elem(self) -> Option<Ty> {
        match self {
            Self::Groups => Some(Self::Usernames),
            Self::Hosts => Some(Self::Scalar),
            Self::TagOwners => Some(Self::Owners),
            Self::RoutesMap => Some(Self::AutoApprovers),
            Self::DerpRegionScoreMap => Some(Self::Scalar),
            Self::DerpRegionsMap => Some(Self::DerpRegion),
            Self::GrantApp => Some(Self::None),
            _ => None,
        }
    }

    fn struct_fields(self) -> Option<&'static [(&'static str, Ty)]> {
        match self {
            Self::Policy => Some(&[
                ("groups", Self::Groups),
                ("hosts", Self::Hosts),
                ("tagOwners", Self::TagOwners),
                ("acls", Self::Acls),
                ("grants", Self::Grants),
                ("nodeAttrs", Self::NodeAttrs),
                (
                    "autoApprovers",
                    Self::Struct(StructKind::AutoApproverPolicy),
                ),
                ("ssh", Self::Sshs),
                ("tests", Self::Tests),
                ("sshTests", Self::SshTests),
                ("randomizeClientPort", Self::Scalar),
                ("derpMap", Self::DerpMap),
            ]),
            Self::Struct(StructKind::Acl) => Some(&[
                ("action", Self::Scalar),
                ("proto", Self::Scalar),
                ("src", Self::Aliases),
                ("dst", Self::AliasWithPortsSlice),
            ]),
            Self::Struct(StructKind::Grant) => Some(&[
                ("src", Self::Aliases),
                ("dst", Self::Aliases),
                ("ip", Self::ProtocolPorts),
                ("app", Self::GrantApp),
                ("via", Self::Tags),
            ]),
            Self::Struct(StructKind::NodeAttrGrant) => Some(&[
                ("target", Self::Aliases),
                ("attr", Self::Strings),
                ("ipPool", Self::Prefixes),
            ]),
            Self::Struct(StructKind::Ssh) => Some(&[
                ("action", Self::Scalar),
                ("src", Self::SshSrcAliases),
                ("dst", Self::SshDstAliases),
                ("users", Self::SshUsers),
                ("checkPeriod", Self::Scalar),
                ("acceptEnv", Self::Strings),
            ]),
            Self::Struct(StructKind::PolicyTest) => Some(&[
                ("src", Self::Scalar),
                ("proto", Self::Scalar),
                ("accept", Self::Strings),
                ("deny", Self::Strings),
            ]),
            Self::Struct(StructKind::SshPolicyTest) => Some(&[
                ("src", Self::Scalar),
                ("dst", Self::SshTestDestinations),
                ("accept", Self::SshUsers),
                ("deny", Self::SshUsers),
                ("check", Self::SshUsers),
            ]),
            Self::Struct(StructKind::AutoApproverPolicy) => {
                Some(&[("routes", Self::RoutesMap), ("exitNode", Self::AutoApprovers)])
            }
            Self::DerpMap => Some(&[
                ("HomeParams", Self::DerpHomeParams),
                ("Regions", Self::DerpRegionsMap),
                ("omitDefaultRegions", Self::Scalar),
            ]),
            Self::DerpHomeParams => {
                Some(&[("RegionScore", Self::DerpRegionScoreMap)])
            }
            Self::DerpRegion => Some(&[
                ("RegionID", Self::Scalar),
                ("RegionCode", Self::Scalar),
                ("RegionName", Self::Scalar),
                ("Latitude", Self::Scalar),
                ("Longitude", Self::Scalar),
                ("Avoid", Self::Scalar),
                ("NoMeasureNoHome", Self::Scalar),
                ("Nodes", Self::DerpNodes),
            ]),
            Self::DerpNode => Some(&[
                ("Name", Self::Scalar),
                ("RegionID", Self::Scalar),
                ("HostName", Self::Scalar),
                ("CertName", Self::Scalar),
                ("IPv4", Self::Scalar),
                ("IPv6", Self::Scalar),
                ("STUNPort", Self::Scalar),
                ("STUNOnly", Self::Scalar),
                ("DERPPort", Self::Scalar),
                ("InsecureForTests", Self::Scalar),
                ("STUNTestIP", Self::Scalar),
                ("CanPort80", Self::Scalar),
            ]),
            _ => None,
        }
    }
}

/// Go's \`foldName\` (\`encoding/json/v2/fold.go\`): ASCII letters folded to upper
/// case, \`_\` and \`-\` dropped; non-ASCII folded to lower case.
pub(crate) fn fold_name(s: &str) -> String {
    let mut out = String::with_capacity(s.len());

    for c in s.chars() {
        if c.is_ascii() {
            if c == '_' || c == '-' {
                continue;
            }

            out.push(c.to_ascii_uppercase());
        } else {
            for l in c.to_lowercase() {
                out.push(l);
            }
        }
    }

    out
}

/// \`decodedName\` (\`report.go:455\`): the name the decoder reads the string
/// literal \`raw\` into as an element of the list type \`list\`.
fn decoded_name(list: Ty, raw: &[u8]) -> Option<String> {
    match list {
        Ty::Aliases
        | Ty::SshSrcAliases
        | Ty::SshDstAliases
        | Ty::SshTestDestinations => {
            let text = match json_string_or_null(raw)? {
                None => String::new(),
                Some(s) => s,
            };
            let trimmed = text.trim();

            parse_alias(trimmed)
        }
        Ty::AliasWithPortsSlice => {
            let text = json_string_or_null(raw)??;

            if !text.contains(':') {
                return None;
            }

            let (destination, ports) = split_destination_and_port(&text)?;
            parse_port_ranges(&ports)?;
            parse_alias(&destination)?;
            alias_validate(&destination)?;

            parse_alias(&destination)
        }
        Ty::Owners | Ty::AutoApprovers => {
            let s = json_string_or_null(raw)??;

            if is_user(&s) || is_group(&s) || is_tag(&s) {
                Some(s)
            } else {
                None
            }
        }
        Ty::Usernames => {
            let text = std::str::from_utf8(raw).ok()?;
            let trimmed = text.trim_matches('"');

            trimmed.contains('@').then(|| trimmed.to_owned())
        }
        Ty::SshUsers => {
            let s = json_string_or_null(raw)?;
            Some(s.unwrap_or_default().trim().to_owned())
        }
        Ty::Tags => {
            let text = std::str::from_utf8(raw).ok()?;
            let trimmed = text.trim_matches('"');

            if !is_tag(trimmed) {
                return None;
            }

            let rest = trimmed.strip_prefix("tag:")?;
            let first = rest.chars().next()?;

            first.is_ascii_alphabetic().then(|| trimmed.to_owned())
        }
        Ty::Prefixes
        | Ty::Strings
        | Ty::ProtocolPorts
        | Ty::Scalar
        | Ty::None
        | Ty::Policy
        | Ty::Struct(_)
        | Ty::Acls
        | Ty::Grants
        | Ty::NodeAttrs
        | Ty::Sshs
        | Ty::Tests
        | Ty::SshTests
        | Ty::DerpNodes
        | Ty::Groups
        | Ty::Hosts
        | Ty::TagOwners
        | Ty::RoutesMap
        | Ty::DerpRegionScoreMap
        | Ty::DerpRegionsMap
        | Ty::GrantApp
        | Ty::DerpMap
        | Ty::DerpRegion
        | Ty::DerpNode
        | Ty::DerpHomeParams => None,
    }
}

/// Unmarshals a JSON string literal \`raw\`: \`Some(Some(s))\` for a string,
/// \`Some(None)\` for null, \`None\` for any other value.
fn json_string_or_null(raw: &[u8]) -> Option<Option<String>> {
    let trimmed = raw.trim_ascii();

    if trimmed == b"null" {
        return Some(None);
    }

    if trimmed.first() != Some(&b'"') {
        return None;
    }

    serde_json::from_slice::<String>(trimmed).ok().map(Some)
}

/// \`parseAlias\` (\`types.go:1151\`), returning \`Alias.String()\`.
fn parse_alias(text: &str) -> Option<String> {
    if let Some(prefix) = parse_prefix_string(text) {
        return Some(prefix);
    }

    if text == "*" {
        return Some(String::from("*"));
    }

    if is_user(text) || is_group(text) || is_tag(text) || is_autogroup(text)
    {
        return Some(text.to_owned());
    }

    if is_host(text) {
        return Some(text.to_owned());
    }

    None
}

fn is_user(s: &str) -> bool {
    s.contains('@')
}
fn is_group(s: &str) -> bool {
    s.starts_with("group:")
}
fn is_tag(s: &str) -> bool {
    s.starts_with("tag:")
}
fn is_autogroup(s: &str) -> bool {
    s.starts_with("autogroup:")
}
fn is_host(s: &str) -> bool {
    !is_user(s) && !s.contains(':')
}

/// \`Prefix.parseString\` returning the prefix in Go's \`Prefix.String()\` form.
fn parse_prefix_string(text: &str) -> Option<String> {
    if !text.contains('/') {
        // An IPv6 zone is read and dropped, as the original's Addr.Prefix does.
        let (address, zoned) = match text.split_once('%') {
            Some((address, zone)) if !zone.is_empty() => (address, true),
            _ => (text, false),
        };

        let addr: std::net::IpAddr = if zoned {
            std::net::IpAddr::V6(address.parse().ok()?)
        } else {
            address.parse().ok()?
        };

        return Some(addr.to_string());
    }

    let (address, bits) = text.rsplit_once('/')?;
    let addr: std::net::IpAddr = address.parse().ok()?;
    let max = if addr.is_ipv4() { 32 } else { 128 };

    if bits.is_empty()
        || !bits.bytes().all(|b| b.is_ascii_digit())
        || (bits.len() > 1 && bits.starts_with('0'))
    {
        return None;
    }

    let bits_num: u32 = bits.parse().ok()?;
    if bits_num > max {
        return None;
    }

    Some(format!("{addr}/{bits_num}"))
}

/// The concrete alias's \`Validate\`, as \`AliasWithPorts\` calls it.
fn alias_validate(text: &str) -> Option<()> {
    if parse_prefix_string(text).is_some() || text == "*" {
        return Some(());
    }

    if is_user(text) || is_group(text) {
        return Some(());
    }

    if is_tag(text) {
        let rest = text.strip_prefix("tag:")?;
        let first = rest.chars().next()?;

        return first.is_ascii_alphabetic().then_some(());
    }

    if is_autogroup(text) {
        const ALLOWED: &[&str] = &[
            "autogroup:internet",
            "autogroup:member",
            "autogroup:nonroot",
            "autogroup:tagged",
            "autogroup:self",
            "autogroup:danger-all",
        ];

        return ALLOWED.contains(&text).then_some(());
    }

    if is_host(text) {
        return Some(());
    }

    None
}

/// \`splitDestinationAndPort\` (\`utils.go:35\`), with \`None\` on any refusal.
fn split_destination_and_port(input: &str) -> Option<(String, String)> {
    let mut input = input.to_owned();

    if let Some(rest) = input.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = &rest[..close];
        let after = &rest[close + 1..];

        let address: std::net::IpAddr = host.parse().ok()?;
        if !address.is_ipv6() {
            return None;
        }

        if after.is_empty() || !(after.starts_with(':') || after.starts_with('/'))
        {
            return None;
        }

        input = format!("{host}{after}");
    }

    let (destination, ports) = input.rsplit_once(':')?;

    if destination.is_empty() || ports.is_empty() {
        return None;
    }

    Some((destination.to_owned(), ports.to_owned()))
}

/// \`parsePortRange\` (\`utils.go:80\`) for a validity check.
fn parse_port_ranges(text: &str) -> Option<()> {
    if text == "*" {
        return Some(());
    }

    for part in text.split(',') {
        if part.contains('-') {
            let parts: Vec<&str> = part.split('-').collect();

            if parts.len() != 2 || parts[0].is_empty() || parts[1].is_empty() {
                return None;
            }

            let first = parse_port_number(parts[0])?;
            let last = parse_port_number(parts[1])?;

            if first > last {
                return None;
            }
        } else {
            let port = parse_port_number(part)?;

            if port < 1 {
                return None;
            }
        }
    }

    Some(())
}

/// \`parsePort\` (\`utils.go:131\`).
fn parse_port_number(text: &str) -> Option<u16> {
    let bytes = text.as_bytes();
    let digits = match bytes.first() {
        Some(b'+' | b'-') => &bytes[1..],
        _ => bytes,
    };

    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }

    let number: i64 = text.parse().ok()?;
    u16::try_from(number).ok()
}
