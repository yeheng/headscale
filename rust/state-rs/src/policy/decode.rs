//! The decode half of `unmarshalPolicy` (`types.go:3819`): a policy's HuJSON
//! AST as a [`Policy`], refused where the original refuses it, in its words
//! and at its place.
//!
//! The original decodes the text with `encoding/json/v2` after stripping the
//! metadata members, and places every problem through the decoder's JSON
//! pointer and byte offset; a type with an `UnmarshalJSON` of its own reads its
//! bytes again and places its own errors at the value it was handed, after the
//! decoder has checked the whole of that value for a name given twice. This
//! module walks the AST once with the same rules, so a refusal carries its
//! place directly: the sentence [`report::explain`] answers, the text the
//! older APIs print, and the `path: message` of the legacy [`Error`].
//!
//! [`report::explain`]: crate::policy::report::explain

use std::collections::HashSet;

use tailcfg_rs::{DERPHomeParams, DERPMap, DERPNode, DERPRegion, DERPRegionID};

use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::policy::hujson::{self, Kind, Member, Node, Value};
use crate::policy::report::{self, ERR_POLICY_NOT_OBJECT, Failure, go_quote};

/// Which step of the original's decode refuses, which decides how it wraps
/// the problem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RefusalKind {
    /// `hujson.Parse`: `parsing HuJSON: …`.
    Syntax,
    /// A name given twice: `parsing policy from bytes: …`.
    Duplicate,
    /// A value the type refuses: `parsing policy from bytes: …`.
    Semantic,
    /// A member no type reads, placed by `atPointer` and not wrapped.
    Unknown,
}

/// A refusal of the decode before it is shaped: what [report::explain]
/// answers, what the older APIs print, where, and the legacy path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Refusal {
    kind: RefusalKind,
    message: String,
    display: String,
    line: i64,
    column: i64,
    path: String,
}

impl Refusal {
    /// The refusal as the original's error tree.
    #[must_use]
    pub(crate) fn failure(self) -> Failure {
        let placed = Failure::placed(self.message, self.display, self.line, self.column);

        match self.kind {
            RefusalKind::Syntax => Failure::wrap("parsing HuJSON", placed),
            RefusalKind::Duplicate | RefusalKind::Semantic => Failure::wrap("parsing policy from bytes", placed),
            RefusalKind::Unknown => placed,
        }
    }

    /// The refusal as the legacy decode error.
    #[must_use]
    pub(crate) fn legacy(self) -> Error {
        Error::at(self.path, self.display)
    }
}

type DResult<T> = Result<T, Refusal>;

/// One member an object's type reads: where it is, the field it fills and
/// its name as written.
struct Field {
    index: usize,
    name: &'static str,
    /// The member's name as the text spells it.
    raw: String,
    /// Why the decoder refuses this member, which it answers when it reaches
    /// the member: the values before it are decoded first.
    refusal: Option<Refusal>,
}

/// `unmarshalPolicy` over the AST of the text.
struct Decoder<'a> {
    b: &'a [u8],
    /// Whether members named `#…` are metadata, which the original strips
    /// everywhere except inside a member named `app`, exactly as written.
    strip: bool,
    /// The standardized text, read once a capability payload needs its raw
    /// bytes.
    standard: Option<Vec<u8>>,
}

/// The JSON fields of the DERP types, as the original reads them.
const DERP_MAP_FIELDS: &[&str] = &["homeparams", "regions", "omitdefaultregions"];
const HOME_PARAMS_FIELDS: &[&str] = &["regionscore"];
const REGION_FIELDS: &[&str] = &[
    "regionid",
    "regioncode",
    "regionname",
    "latitude",
    "longitude",
    "avoid",
    "nomeasurenohome",
    "nodes",
];
const DERP_NODE_FIELDS: &[&str] = &[
    "name",
    "regionid",
    "hostname",
    "certname",
    "ipv4",
    "ipv6",
    "stunport",
    "stunonly",
    "derpport",
    "insecurefortests",
    "stuntestip",
    "canport80",
];

const ACL_FIELDS: &[&str] = &["action", "proto", "src", "dst"];
const GRANT_FIELDS: &[&str] = &["src", "dst", "ip", "app", "via"];
const NODE_ATTR_FIELDS: &[&str] = &["target", "attr", "ippool"];
const AUTO_APPROVER_FIELDS: &[&str] = &["routes", "exitnode"];
const SSH_FIELDS: &[&str] = &["action", "src", "dst", "users", "checkperiod", "acceptenv"];
const TEST_FIELDS: &[&str] = &["src", "proto", "accept", "deny"];
const SSH_TEST_FIELDS: &[&str] = &["src", "dst", "accept", "deny", "check"];

/// `unmarshalPolicy`'s decode: empty bytes are no policy; otherwise the text
/// as a policy, refused as the original refuses it.
///
/// `validate()` is not run here; it is [`crate::policy::validate`].
///
/// # Errors
///
/// [`Failure`], wrapped as the original wraps it.
pub fn decode_policy(b: &[u8]) -> Result<Option<Policy>, Failure> {
    decode(b).map_err(Refusal::failure)
}

/// The same decode, with the refusal kept as data for the legacy error.
pub(crate) fn decode(b: &[u8]) -> Result<Option<Policy>, Refusal> {
    if b.is_empty() {
        return Ok(None);
    }

    let ast = hujson::parse(b).map_err(|error| syntax(b, error))?;

    Ok(Some(Decoder::new(b).policy(&ast)?))
}

/// `hujsonPlaced` (`report.go:716`): a syntax error at its line and column,
/// with the two sentences of the original for a byte-order mark and a text
/// that ends early.
fn syntax(_b: &[u8], error: hujson::Error) -> Refusal {
    let message = error.message();

    let message = if message.contains("'\\ufeff'") {
        String::from(
            "the text has a byte-order mark, which HuJSON does not allow; save the file without it",
        )
    } else if message.ends_with("unexpected EOF") {
        String::from("the text ends before the policy does")
    } else {
        message.to_owned()
    };

    Refusal {
        kind: RefusalKind::Syntax,
        display: format!(
            "hujson: line {}, column {}: {}",
            error.line(),
            error.column(),
            error.message()
        ),
        message,
        line: i64::try_from(error.line()).unwrap_or(i64::MAX),
        column: i64::try_from(error.column()).unwrap_or(i64::MAX),
        path: String::from("policy"),
    }
}

impl<'a> Decoder<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self {
            b,
            strip: true,
            standard: None,
        }
    }

    fn refusal(
        &self,
        kind: RefusalKind,
        at: &Node<'_>,
        message: String,
        display: String,
        path: impl Into<String>,
    ) -> Refusal {
        let (line, column) = report::line_column(self.b, at.start);

        Refusal {
            kind,
            message,
            display,
            line,
            column,
            path: path.into(),
        }
    }

    /// The type did not take the value: `has a value of the wrong type`, at
    /// the value.
    fn wrong_type(&self, at: &Node<'_>, path: impl Into<String>) -> Refusal {
        let message = String::from("has a value of the wrong type");

        self.refusal(RefusalKind::Semantic, at, message.clone(), message, path)
    }

    /// An error a type built for the bytes it was handed, at the value.
    fn own(&self, at: &Node<'_>, message: String, path: impl Into<String>) -> Refusal {
        self.refusal(RefusalKind::Semantic, at, message.clone(), message, path)
    }

    fn unknown(&self, at: &Node<'_>, name: &str, path: impl Into<String>) -> Refusal {
        let message = format!("unknown field: {}", go_quote(name));

        self.refusal(RefusalKind::Unknown, at, message.clone(), message, path)
    }

    fn duplicate(&self, name: &Node<'_>, key: &str, path: impl Into<String>) -> Refusal {
        let message = format!(
            "{} is named twice in the same object; name it once",
            go_quote(key)
        );

        self.refusal(RefusalKind::Duplicate, name, message.clone(), message, path)
    }

    /// The bytes the original hands an `UnmarshalJSON` method: as written
    /// for a literal, standardized otherwise (a comment inside is blanked).
    fn raw_text(&mut self, node: &Node<'_>) -> DResult<String> {
        match &node.value {
            Value::Literal(literal) => Ok(String::from_utf8_lossy(literal.bytes).into_owned()),
            _ => self.standardized(node),
        }
    }

    /// The value's bytes from the standardized text.
    fn standardized(&mut self, node: &Node<'_>) -> DResult<String> {
        if self.standard.is_none() {
            let standard = hujson::standardize(self.b).map_err(|error| syntax(self.b, error))?;

            self.standard = Some(standard);
        }

        let standard = self.standard.as_deref().unwrap_or_default();

        Ok(String::from_utf8_lossy(&standard[node.start..node.end]).into_owned())
    }

    /// The decoder's check of a value handed to a method: the whole of it,
    /// for a name given twice, before the method reads any of it.
    fn check_duplicates(&self, node: &Node<'_>, path: &str) -> DResult<()> {
        match &node.value {
            Value::Object(_) => {
                let mut seen = HashSet::new();

                for member in members(node) {
                    let key = key_text(&member.name);

                    if self.strip && key.starts_with('#') {
                        continue;
                    }

                    if !seen.insert(key.clone()) {
                        return Err(self.duplicate(&member.name, &key, path));
                    }

                    self.check_duplicates(&member.value, path)?;
                }
            }
            Value::Array(_) => {
                for element in elements(node) {
                    self.check_duplicates(element, path)?;
                }
            }
            Value::Literal(_) => {}
        }

        Ok(())
    }

    /// The members an object's type reads, in the order of the text, each
    /// matched to its field by the original's fold (any case, `-` and `_`
    /// dropped); a member no field reads and a field named twice are refused
    /// where the decoder meets them.
    fn fields(&mut self, node: &Node<'a>, known: &[&'static str], path: &str) -> DResult<Vec<Field>> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();

        for (index, member) in members(node).iter().enumerate() {
            let key = key_text(&member.name);

            if self.strip && key.starts_with('#') {
                continue;
            }

            let folded = report::fold_name(&key);

            let mut refusal = None;
            let mut name = "";

            match known.iter().find(|field| report::fold_name(field) == folded) {
                None => refusal = Some(self.unknown(&member.value, &key, path)),
                Some(field) if seen.contains(field) => {
                    refusal = Some(self.duplicate(&member.name, &key, path));
                }
                Some(field) => {
                    seen.insert(*field);
                    name = field;
                }
            }

            out.push(Field {
                index,
                name,
                raw: key,
                refusal,
            });
        }

        Ok(out)
    }

    /// The members of a native map, in the order of the text. A key given
    /// twice carries its refusal, which the caller answers when it reaches
    /// the member: the entries before it are decoded first.
    fn map(&self, node: &Node<'a>, path: &str) -> DResult<Vec<(usize, String, Option<Refusal>)>> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();

        for (index, member) in members(node).iter().enumerate() {
            let key = key_text(&member.name);

            if self.strip && key.starts_with('#') {
                continue;
            }

            let refusal = seen
                .insert(key.clone())
                .then_some(())
                .map_or_else(|| Some(self.duplicate(&member.name, &key, path)), |_| None);

            out.push((index, key, refusal));
        }

        Ok(out)
    }

    /// `Policy`: a JSON `null` is the original's nil policy.
    fn policy(&mut self, node: &Node<'a>) -> DResult<Policy> {
        if is_null(node) {
            return Ok(Policy::default());
        }

        if node.kind() != Kind::Object {
            // `semanticPlaced` with no pointer: the root is not an object.
            return Err(Refusal {
                kind: RefusalKind::Semantic,
                message: ERR_POLICY_NOT_OBJECT.to_owned(),
                display: ERR_POLICY_NOT_OBJECT.to_owned(),
                line: 1,
                column: 1,
                path: String::from("policy"),
            });
        }

        let mut policy = Policy::default();

        for field in self.fields(node, POLICY_FIELDS, "policy")? {

            if let Some(refusal) = field.refusal {

                return Err(refusal);

            }
            let value = &members(node)[field.index].value;

            match field.name {
                "groups" => policy.groups = self.groups(value, "groups")?,
                "hosts" => policy.hosts = self.hosts(value, "hosts")?,
                "tagowners" => policy.tag_owners = self.tag_owners(value, "tagOwners")?,
                "acls" => {
                    policy.has_acls = !is_null(value);
                    policy.acls = self.acls(value, "acls")?;
                }
                "grants" => {
                    policy.has_grants = !is_null(value);
                    policy.grants = self.grants(value, "grants")?;
                }
                "nodeattrs" => policy.node_attrs = self.node_attrs(value, "nodeAttrs")?,
                "autoapprovers" => {
                    policy.auto_approvers = self.auto_approvers(value, "autoApprovers")?;
                }
                "ssh" => policy.ssh = self.ssh_rules(value, "ssh")?,
                "tests" => policy.tests = self.tests(value, "tests")?,
                "sshtests" => policy.ssh_tests = self.ssh_tests(value, "sshTests")?,
                "randomizeclientport" => {
                    policy.randomize_client_port = self.boolean(value, "randomizeClientPort")?;
                }
                "derpmap" => policy.derp_map = self.derp_map(value, "derpMap")?,
                _ => unreachable!("a policy field"),
            }
        }

        Ok(policy)
    }

    /// `Groups.UnmarshalJSON` (`types.go:1667`): every error is the
    /// method's own, at the whole value.
    fn groups(&mut self, node: &Node<'a>, path: &str) -> DResult<Vec<(Group, Vec<Username>)>> {
        if is_null(node) {
            return Ok(Vec::new());
        }

        self.check_duplicates(node, path)?;

        if node.kind() != Kind::Object {
            return Err(self.wrong_type(node, path));
        }

        let entries = self.map(node, path)?;

        // The inner decode of the map reads key by key: a name given twice
        // is refused there, before any name or shape is looked at.
        for (_, _, refusal) in &entries {
            if let Some(refusal) = refusal {
                return Err(refusal.clone());
            }
        }

        // The names first, then the shapes.
        for (_, key, _) in &entries {
            if !is_group(key) {
                return Err(self.own(
                    node,
                    format!("group must start with 'group:', got: {}", go_quote(key)),
                    path,
                ));
            }
        }

        let mut raw: Vec<(String, Vec<String>)> = Vec::with_capacity(entries.len());

        for (index, key, _) in entries {
            let value = &members(node)[index].value;
            let group = go_quote(&key);

            if let Value::Array(array) = &value.value {
                let mut usernames = Vec::with_capacity(array.elements.len());

                for element in &array.elements {
                    // A null item is no string either.
                    let Some(Some(text)) = string_value(element) else {
                        return Err(self.own(
                            node,
                            format!(
                                "invalid group member type: group {group} expected string but got {}",
                                go_type(element)
                            ),
                            path,
                        ));
                    };

                    usernames.push(text);
                }

                raw.push((key, usernames));
            } else if let Value::Literal(literal) = &value.value
                && literal.kind == Kind::String
            {
                return Err(self.own(
                    node,
                    format!(
                        "group value must be an array of users: group {group} got string: {}",
                        go_quote(&string_value(value).unwrap_or_default().unwrap_or_default())
                    ),
                    path,
                ));
            } else {
                return Err(self.own(
                    node,
                    format!(
                        "group value must be an array of users: group {group} got {}",
                        go_type(value)
                    ),
                    path,
                ));
            }
        }

        // Group-in-group references, the keys reverse-sorted.
        let mut order: Vec<usize> = (0..raw.len()).collect();

        order.sort_by(|a, b| raw[*a].0.cmp(&raw[*b].0));
        order.reverse();

        for index in order {
            for username in &raw[index].1 {
                let message = if is_group(username) {
                    "group members cannot be recursive"
                } else if username.starts_with("user:*@") {
                    "invalid group member type"
                } else {
                    continue;
                };

                return Err(self.own(
                    node,
                    format!(
                        "groups[{}]: {}: {message}",
                        go_quote(&raw[index].0),
                        go_quote(username)
                    ),
                    path,
                ));
            }
        }

        // Stored sorted by key, as the maps the captures print are.
        raw.sort_by(|a, b| a.0.cmp(&b.0));

        let mut out = Vec::with_capacity(raw.len());

        for (name, usernames) in raw {
            let mut members = Vec::with_capacity(usernames.len());

            for username in usernames {
                if !is_user(&username) {
                    return Err(self.own(
                        node,
                        format!("username must contain @, got: {}", go_quote(&username)),
                        path,
                    ));
                }

                members.push(Username(username));
            }

            out.push((Group(name), members));
        }

        Ok(out)
    }

    /// `Hosts.UnmarshalJSON` (`types.go:1778`): the shapes by an inner
    /// decode of a string map, at the member; the names and the addresses
    /// by the method, at the whole value.
    fn hosts(&mut self, node: &Node<'a>, path: &str) -> DResult<Vec<(Host, Prefix)>> {
        if is_null(node) {
            return Ok(Vec::new());
        }

        self.check_duplicates(node, path)?;

        if node.kind() != Kind::Object {
            return Err(self.wrong_type(node, path));
        }

        let mut raw: Vec<(String, String)> = Vec::new();

        for (index, key, refusal) in self.map(node, path)? {
            let value = &members(node)[index].value;

            if let Some(refusal) = refusal {
                return Err(refusal);
            }

            if let Some(text) = string_value(value) {
                raw.push((key, text.unwrap_or_default()));
            } else {
                return Err(self.wrong_type(value, format!("{path}[{}]", go_quote(&key))));
            }
        }

        raw.sort_by(|a, b| a.0.cmp(&b.0));

        let mut out = Vec::with_capacity(raw.len());

        for (name, address) in raw {
            if !is_host(&name) {
                return Err(self.own(
                    node,
                    format!("invalid hostname: {}", go_quote(&name)),
                    path,
                ));
            }

            let prefix = parse_string_prefix(&address).map_err(|_| {
                self.own(
                    node,
                    format!(
                        "hostname contains invalid IP address: hostname {} address {}",
                        go_quote(&name),
                        go_quote(&address)
                    ),
                    path,
                )
            })?;

            out.push((Host(name), prefix));
        }

        Ok(out)
    }

    /// `TagOwners`, a native map of `Tag` keys: a key the type refuses is
    /// placed at the member's value; `tagOwners[%q]: …` reshapes a tag
    /// whose name does not start with a letter (`unmarshalPolicy`).
    fn tag_owners(&mut self, node: &Node<'a>, path: &str) -> DResult<Vec<(Tag, Vec<Owner>)>> {
        if is_null(node) {
            return Ok(Vec::new());
        }

        if node.kind() != Kind::Object {
            return Err(self.wrong_type(node, path));
        }

        let mut out = Vec::new();

        for (index, key, refusal) in self.map(node, path)? {
            let value = &members(node)[index].value;

            if let Some(refusal) = refusal {
                return Err(refusal);
            }

            if let Err(message) = tag_validate(&key) {
                return Err(match message {
                    TagError::Prefix => self.own(
                        value,
                        format!("tag must start with 'tag:', got: {}", go_quote(&key)),
                        path,
                    ),
                    TagError::Letter => self.refusal(
                        RefusalKind::Unknown,
                        value,
                        format!(
                            "tagOwners[{}]: tag names must start with a letter, after 'tag:'",
                            go_quote(&key)
                        ),
                        String::from("tag names must start with a letter, after 'tag:'"),
                        path,
                    ),
                });
            }

            let owners = self.owners(value, &format!("{path}[{}]", go_quote(&key)), OwnerKind::Owner)?;
            out.push((Tag(key), owners));
        }

        out.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));

        Ok(out)
    }

    /// `Owners` / `AutoApprovers`: a list whose elements each read their own
    /// bytes (`unmarshalPointer`).
    fn owners(&mut self, node: &Node<'a>, path: &str, kind: OwnerKind) -> DResult<Vec<Owner>> {
        if is_null(node) {
            return Ok(Vec::new());
        }

        self.check_duplicates(node, path)?;

        if node.kind() != Kind::Array {
            return Err(self.wrong_type(node, path));
        }

        let mut out = Vec::new();

        for (index, element) in elements(node).iter().enumerate() {
            let element_path = format!("{path}[{index}]");

            self.check_duplicates(element, &element_path)?;

            let Some(text) = string_value(element) else {
                return Err(self.wrong_type(element, element_path));
            };

            let text = text.unwrap_or_default();

            match (kind, parse_owner(&text)) {
                (OwnerKind::Owner, Ok(owner)) => out.push(owner),
                (OwnerKind::AutoApprover, Ok(Owner::AutoGroup(_)))
                | (_, Err(())) => {
                    let what = match kind {
                        OwnerKind::Owner => "invalid owner format",
                        OwnerKind::AutoApprover => "invalid auto approver format",
                    };

                    return Err(self.own(element, format!("{what}: {}", go_quote(&text)), element_path));
                }
                (OwnerKind::AutoApprover, Ok(owner)) => out.push(owner),
            }
        }

        Ok(out)
    }

    /// `[]ACL`.
    fn acls(&mut self, node: &Node<'a>, path: &str) -> DResult<Vec<Acl>> {
        if is_null(node) {
            return Ok(Vec::new());
        }

        if node.kind() != Kind::Array {
            return Err(self.wrong_type(node, path));
        }

        let mut out = Vec::new();

        for (index, element) in elements(node).iter().enumerate() {
            let element_path = format!("{path}[{index}]");

            if is_null(element) {
                out.push(zero_acl());

                continue;
            }

            if element.kind() != Kind::Object {
                return Err(self.wrong_type(element, &element_path));
            }

            let mut acl = zero_acl();

            for field in self.fields(element, ACL_FIELDS, &element_path)? {

                if let Some(refusal) = field.refusal {

                    return Err(refusal);

                }
                let value = &members(element)[field.index].value;
                let field_path = format!("{element_path}.{}", field.name);

                match field.name {
                    "action" => acl.action = Some(self.action(value, &field_path)?),
                    "proto" => acl.protocol = self.protocol(value, &field_path)?,
                    "src" => acl.sources = self.aliases(value, &field_path)?,
                    "dst" => acl.destinations = self.destinations(value, &field_path)?,
                    _ => unreachable!("an ACL field"),
                }
            }

            out.push(acl);
        }

        Ok(out)
    }

    /// `Action.UnmarshalJSON` (`types.go:1993`): the raw bytes trimmed of
    /// their quotes, not unescaped.
    fn action(&mut self, node: &Node<'a>, path: &str) -> DResult<Action> {
        self.check_duplicates(node, path)?;

        let text = self.raw_text(node)?.trim_matches('"').to_owned();

        if text == "accept" {
            Ok(Action::Accept)
        } else {
            Err(self.own(
                node,
                format!("action={} is not supported: invalid ACL action", go_quote(&text)),
                path,
            ))
        }
    }

    /// `Protocol.UnmarshalJSON` (`types.go:2119`): lowercased, a number
    /// renamed to its name, then validated.
    fn protocol(&mut self, node: &Node<'a>, path: &str) -> DResult<Protocol> {
        self.check_duplicates(node, path)?;

        let raw = self.raw_text(node)?.trim_matches('"').to_owned();
        let lower = raw.to_lowercase();
        let mut text = lower.clone();

        if let Some(number) = parse_go_atoi(&lower)
            && (0..=255).contains(&number)
            && let Some(name) = protocol_number_name(number)
        {
            text = name.to_owned();
        }

        protocol_validate(&text).map_err(|message| self.own(node, message, path))?;

        Ok(Protocol(text))
    }

    /// `Aliases` (`SSHSrcAliases`, `SSHDstAliases`, `SSHTestDestinations`):
    /// each element an `AliasEnc`, trimmed and only parsed.
    fn aliases(&mut self, node: &Node<'a>, path: &str) -> DResult<Vec<Alias>> {
        if is_null(node) {
            return Ok(Vec::new());
        }

        self.check_duplicates(node, path)?;

        if node.kind() != Kind::Array {
            return Err(self.wrong_type(node, path));
        }

        let mut out = Vec::new();

        for (index, element) in elements(node).iter().enumerate() {
            let element_path = format!("{path}[{index}]");

            self.check_duplicates(element, &element_path)?;

            let Some(text) = string_value(element) else {
                return Err(self.wrong_type(element, element_path));
            };

            let trimmed = text.unwrap_or_default();
            let trimmed = trimmed.trim();

            match parse_alias(trimmed) {
                Ok(alias) => out.push(alias),
                Err(()) => {
                    return Err(self.own(
                        element,
                        format!("invalid alias format: {}", go_quote(trimmed)),
                        element_path,
                    ));
                }
            }
        }

        Ok(out)
    }

    /// `[]AliasWithPorts`: each element reads its own bytes and validates
    /// its alias; a tag whose name does not start with a letter is reshaped
    /// as `tagOwners[%q]` with the element's index (`unmarshalPolicy`).
    fn destinations(&mut self, node: &Node<'a>, path: &str) -> DResult<Vec<AliasWithPorts>> {
        if is_null(node) {
            return Ok(Vec::new());
        }

        if node.kind() != Kind::Array {
            return Err(self.wrong_type(node, path));
        }

        let mut out = Vec::new();

        for (index, element) in elements(node).iter().enumerate() {
            let element_path = format!("{path}[{index}]");

            match self.alias_with_ports(element, &element_path) {
                Ok(destination) => out.push(destination),
                Err(refusal) if refusal.message == ERR_TAG_NAME => {
                    return Err(self.refusal(
                        RefusalKind::Unknown,
                        element,
                        format!("tagOwners[{}]: {ERR_TAG_NAME}", go_quote(&index.to_string())),
                        String::from(ERR_TAG_NAME),
                        element_path,
                    ));
                }
                Err(refusal) => return Err(refusal),
            }
        }

        Ok(out)
    }

    /// `AliasWithPorts.UnmarshalJSON` (`types.go:1201`).
    fn alias_with_ports(&mut self, node: &Node<'a>, path: &str) -> DResult<AliasWithPorts> {
        self.check_duplicates(node, path)?;

        let Some(text) = string_value(node) else {
            return Err(self.own(node, format!("type not supported: {}", go_type(node)), path));
        };

        let Some(text) = text else {
            return Err(self.own(node, String::from("type not supported: <nil>"), path));
        };

        parse_alias_with_ports(&text).map_err(|message| self.own(node, message, path))
    }

    /// `[]Grant`.
    fn grants(&mut self, node: &Node<'a>, path: &str) -> DResult<Vec<Grant>> {
        if is_null(node) {
            return Ok(Vec::new());
        }

        if node.kind() != Kind::Array {
            return Err(self.wrong_type(node, path));
        }

        let mut out = Vec::new();

        for (index, element) in elements(node).iter().enumerate() {
            if is_null(element) {
                out.push(Grant::default());

                continue;
            }

            let element_path = format!("{path}[{index}]");

            if element.kind() != Kind::Object {
                return Err(self.wrong_type(element, &element_path));
            }

            let mut grant = Grant::default();

            for field in self.fields(element, GRANT_FIELDS, &element_path)? {

                if let Some(refusal) = field.refusal {

                    return Err(refusal);

                }
                let value = &members(element)[field.index].value;
                let field_path = format!("{element_path}.{}", field.name);

                match field.name {
                    "src" => grant.sources = self.aliases(value, &field_path)?,
                    "dst" => grant.destinations = self.aliases(value, &field_path)?,
                    "ip" => {
                        grant.internet_protocols = self.protocol_ports(value, &field_path)?;
                    }
                    "app" => {
                        // The payload is handed to peers as written: no
                        // metadata member is stripped inside it.
                        let strip = std::mem::replace(&mut self.strip, field.raw != "app");
                        grant.app = self.app(value, &field_path)?;
                        self.strip = strip;
                    }
                    "via" => grant.via = self.via(value, &field_path)?,
                    _ => unreachable!("a grant field"),
                }
            }

            out.push(grant);
        }

        Ok(out)
    }

    /// `[]ProtocolPort`: each element reads its own bytes.
    fn protocol_ports(&mut self, node: &Node<'a>, path: &str) -> DResult<Vec<ProtocolPort>> {
        if is_null(node) {
            return Ok(Vec::new());
        }

        if node.kind() != Kind::Array {
            return Err(self.wrong_type(node, path));
        }

        let mut out = Vec::new();

        for (index, element) in elements(node).iter().enumerate() {
            let element_path = format!("{path}[{index}]");

            self.check_duplicates(element, &element_path)?;

            let Some(text) = string_value(element) else {
                return Err(self.own(element, format!("type not supported: {}", go_type(element)), element_path));
            };

            let Some(text) = text else {
                return Err(self.own(element, String::from("type not supported: <nil>"), element_path));
            };

            out.push(self.protocol_port(element, &text, &element_path)?);
        }

        Ok(out)
    }

    /// `ProtocolPort.UnmarshalJSON` (`types.go:1262`).
    fn protocol_port(
        &mut self,
        node: &Node<'a>,
        text: &str,
        path: &str,
    ) -> DResult<ProtocolPort> {
        if text == "*" {
            return Ok(ProtocolPort {
                protocol: Protocol(String::from("*")),
                ports: vec![PortRange::ANY],
            });
        }

        let (protocol, ports_part) = if text.contains(':') {
            let parts: Vec<&str> = text.split(':').collect();

            if parts.len() != 2 {
                return Err(self.own(
                    node,
                    format!(
                        "expected only one colon in Internet protocol and port type, got: [{}]({})",
                        parts.join(" "),
                        parts.len()
                    ),
                    path,
                ));
            }

            protocol_validate(parts[0]).map_err(|message| self.own(node, message, path))?;

            (Protocol(parts[0].to_owned()), parts[1])
        } else {
            (Protocol(String::from("*")), text)
        };

        let ports = parse_port_range(ports_part).map_err(|error| {
            self.own(
                node,
                format!("port range {}: {}", go_quote(ports_part), error.message()),
                path,
            )
        })?;

        if ports.len() > 1 {
            return Err(self.own(
                node,
                format!("only one port range allowed: {}", go_quote(text)),
                path,
            ));
        }

        Ok(ProtocolPort { protocol, ports })
    }

    /// `tailcfg.PeerCapMap`: a native map of capability names to lists of
    /// raw values, each list element checked for a name given twice.
    fn app(&mut self, node: &Node<'a>, path: &str) -> DResult<Option<PeerCapMap>> {
        if is_null(node) {
            return Ok(None);
        }

        if node.kind() != Kind::Object {
            return Err(self.wrong_type(node, path));
        }

        let mut out = PeerCapMap::new();

        for (index, key, refusal) in self.map(node, path)? {
            let value = &members(node)[index].value;
            let value_path = format!("{path}[{}]", go_quote(&key));

            if let Some(refusal) = refusal {
                return Err(refusal);
            }

            let raw = if is_null(value) {
                None
            } else if let Value::Array(array) = &value.value {
                let mut raw = Vec::with_capacity(array.elements.len());

                for element in &array.elements {
                    self.check_duplicates(element, &value_path)?;
                    raw.push(self.standardized(element)?);
                }

                Some(raw)
            } else {
                return Err(self.wrong_type(value, value_path));
            };

            out.insert(key, raw);
        }

        Ok(Some(out))
    }

    /// `[]Tag`: every element reads its own bytes, and whatever is wrong
    /// with one reads `via can only be a tag` (`unmarshalPolicy`).
    fn via(&mut self, node: &Node<'a>, path: &str) -> DResult<Vec<Tag>> {
        if is_null(node) {
            return Ok(Vec::new());
        }

        if node.kind() != Kind::Array {
            return Err(self.wrong_type(node, path));
        }

        let mut out = Vec::new();

        for (index, element) in elements(node).iter().enumerate() {
            let element_path = format!("{path}[{index}]");

            self.check_duplicates(element, &element_path)?;

            let Some(text) = string_value(element) else {
                return Err(self.via_not_a_tag(element, &element_path, "has a value of the wrong type"));
            };

            let text = text.unwrap_or_default().trim_matches('"').to_owned();

            if let Err(error) = tag_validate(&text) {
                let display = match error {
                    TagError::Prefix => format!("tag must start with 'tag:', got: {}", go_quote(&text)),
                    TagError::Letter => String::from(ERR_TAG_NAME),
                };

                return Err(self.via_not_a_tag(element, &element_path, &display));
            }

            out.push(Tag(text));
        }

        Ok(out)
    }

    fn via_not_a_tag(&self, at: &Node<'_>, path: &str, display: &str) -> Refusal {
        self.refusal(
            RefusalKind::Unknown,
            at,
            String::from("via can only be a tag"),
            display.to_owned(),
            path,
        )
    }

    /// `[]NodeAttrGrant`.
    fn node_attrs(&mut self, node: &Node<'a>, path: &str) -> DResult<Vec<NodeAttrGrant>> {
        if is_null(node) {
            return Ok(Vec::new());
        }

        if node.kind() != Kind::Array {
            return Err(self.wrong_type(node, path));
        }

        let mut out = Vec::new();

        for (index, element) in elements(node).iter().enumerate() {
            if is_null(element) {
                out.push(NodeAttrGrant::default());

                continue;
            }

            let element_path = format!("{path}[{index}]");

            if element.kind() != Kind::Object {
                return Err(self.wrong_type(element, &element_path));
            }

            let mut grant = NodeAttrGrant::default();

            for field in self.fields(element, NODE_ATTR_FIELDS, &element_path)? {

                if let Some(refusal) = field.refusal {

                    return Err(refusal);

                }
                let value = &members(element)[field.index].value;
                let field_path = format!("{element_path}.{}", field.name);

                match field.name {
                    "target" => grant.targets = self.aliases(value, &field_path)?,
                    "attr" => grant.attrs = self.string_array(value, &field_path)?,
                    "ippool" => grant.ip_pool = self.ip_pool(value, &field_path)?,
                    _ => unreachable!("a nodeAttrs field"),
                }
            }

            out.push(grant);
        }

        Ok(out)
    }

    /// `[]netip.Prefix`: a null or empty element is the invalid zero prefix.
    fn ip_pool(&mut self, node: &Node<'a>, path: &str) -> DResult<Vec<Option<Prefix>>> {
        if is_null(node) {
            return Ok(Vec::new());
        }

        if node.kind() != Kind::Array {
            return Err(self.wrong_type(node, path));
        }

        let mut out = Vec::new();

        for (index, element) in elements(node).iter().enumerate() {
            let element_path = format!("{path}[{index}]");

            let Some(text) = string_value(element) else {
                return Err(self.wrong_type(element, element_path));
            };

            match text {
                Some(text) if !text.is_empty() => {
                    let prefix = go_parse_prefix(&text)
                        .map_err(|message| self.own(element, message, element_path))?;

                    out.push(Some(prefix));
                }
                _ => out.push(None),
            }
        }

        Ok(out)
    }

    /// `AutoApproverPolicy`.
    fn auto_approvers(&mut self, node: &Node<'a>, path: &str) -> DResult<AutoApproverPolicy> {
        if is_null(node) {
            return Ok(AutoApproverPolicy::default());
        }

        if node.kind() != Kind::Object {
            return Err(self.wrong_type(node, path));
        }

        let mut policy = AutoApproverPolicy::default();

        for field in self.fields(node, AUTO_APPROVER_FIELDS, path)? {

            if let Some(refusal) = field.refusal {

                return Err(refusal);

            }
            let value = &members(node)[field.index].value;
            let field_path = format!("{path}.{}", field.name);

            match field.name {
                "routes" => {
                    if is_null(value) {
                        continue;
                    }

                    if value.kind() != Kind::Object {
                        return Err(self.wrong_type(value, &field_path));
                    }

                    // Two spellings of one prefix are one key, named twice.
                    let mut routes = Vec::new();
                    let mut keys: Vec<Option<Prefix>> = Vec::new();

                    for member in members(value) {
                        let key = key_text(&member.name);

                        if self.strip && key.starts_with('#') {
                            continue;
                        }

                        let entry = &member.value;
                        let entry_path = format!("{field_path}[{}]", go_quote(&key));

                        // The zero prefix, which the original keeps: it passes
                        // validation unchanged and resolves no route.
                        let prefix = if key.is_empty() {
                            None
                        } else {
                            Some(
                                go_parse_prefix(&key)
                                    .map_err(|message| self.own(entry, message, &entry_path))?,
                            )
                        };

                        if keys.contains(&prefix) {
                            return Err(self.duplicate(&member.name, &key, &field_path));
                        }

                        keys.push(prefix);

                        let approvers = self.owners(entry, &entry_path, OwnerKind::AutoApprover)?;

                        routes.push((prefix, approvers));
                    }

                    let text = |prefix: &Option<Prefix>| {
                        prefix.map_or_else(|| String::from("invalid Prefix"), |p| p.to_text())
                    };

                    routes.sort_by(|a, b| text(&a.0).cmp(&text(&b.0)));

                    policy.routes = routes;
                }
                "exitnode" => {
                    policy.exit_node = self.owners(value, &field_path, OwnerKind::AutoApprover)?;
                }
                _ => unreachable!("an autoApprovers field"),
            }
        }

        Ok(policy)
    }

    /// `[]SSH`.
    fn ssh_rules(&mut self, node: &Node<'a>, path: &str) -> DResult<Vec<Ssh>> {
        if is_null(node) {
            return Ok(Vec::new());
        }

        if node.kind() != Kind::Array {
            return Err(self.wrong_type(node, path));
        }

        let mut out = Vec::new();

        for (index, element) in elements(node).iter().enumerate() {
            if is_null(element) {
                out.push(Ssh::default());

                continue;
            }

            let element_path = format!("{path}[{index}]");

            if element.kind() != Kind::Object {
                return Err(self.wrong_type(element, &element_path));
            }

            let mut ssh = Ssh::default();

            for field in self.fields(element, SSH_FIELDS, &element_path)? {

                if let Some(refusal) = field.refusal {

                    return Err(refusal);

                }
                let value = &members(element)[field.index].value;
                let field_path = format!("{element_path}.{}", field.name);

                match field.name {
                    "action" => ssh.action = self.ssh_action(value, &field_path)?,
                    "src" => ssh.sources = self.aliases(value, &field_path)?,
                    "dst" => ssh.destinations = self.aliases(value, &field_path)?,
                    "users" => ssh.users = self.ssh_users(value, &field_path)?,
                    "checkperiod" => {
                        // A pointer: null is absent and the method is not called.
                        if !is_null(value) {
                            ssh.check_period = Some(self.check_period(value, &field_path)?);
                        }
                    }
                    "acceptenv" => ssh.accept_env = self.string_array(value, &field_path)?,
                    _ => unreachable!("an SSH field"),
                }
            }

            out.push(ssh);
        }

        Ok(out)
    }

    /// `SSHAction.UnmarshalJSON` (`types.go:2018`): the raw bytes trimmed
    /// of their quotes and of white space.
    fn ssh_action(&mut self, node: &Node<'a>, path: &str) -> DResult<SshAction> {
        self.check_duplicates(node, path)?;

        let text = self.raw_text(node)?;
        let text = text.trim_matches('"').trim();

        match text {
            "" => Ok(SshAction::Unspecified),
            "accept" => Ok(SshAction::Accept),
            "check" => Ok(SshAction::Check),
            other => Err(self.own(
                node,
                format!("{} is not a valid action", go_quote(other)),
                path,
            )),
        }
    }

    /// `[]SSHUser`: each element reads its own bytes, trimmed.
    fn ssh_users(&mut self, node: &Node<'a>, path: &str) -> DResult<Vec<String>> {
        if is_null(node) {
            return Ok(Vec::new());
        }

        self.check_duplicates(node, path)?;

        if node.kind() != Kind::Array {
            return Err(self.wrong_type(node, path));
        }

        let mut out = Vec::new();

        for (index, element) in elements(node).iter().enumerate() {
            let element_path = format!("{path}[{index}]");

            self.check_duplicates(element, &element_path)?;

            let Some(text) = string_value(element) else {
                return Err(self.wrong_type(element, element_path));
            };

            out.push(text.unwrap_or_default().trim().to_owned());
        }

        Ok(out)
    }

    /// `SSHCheckPeriod.UnmarshalJSON` (`types.go:3470`): the raw bytes
    /// trimmed of their quotes, not of white space.
    fn check_period(&mut self, node: &Node<'a>, path: &str) -> DResult<SshCheckPeriod> {
        self.check_duplicates(node, path)?;

        let text = self.raw_text(node)?.trim_matches('"').to_owned();

        if text == "always" {
            return Ok(SshCheckPeriod::Always);
        }

        parse_go_duration(&text)
            .map(SshCheckPeriod::Duration)
            .map_err(|message| self.own(node, message, path))
    }

    /// `[]PolicyTest`.
    fn tests(&mut self, node: &Node<'a>, path: &str) -> DResult<Vec<PolicyTest>> {
        if is_null(node) {
            return Ok(Vec::new());
        }

        if node.kind() != Kind::Array {
            return Err(self.wrong_type(node, path));
        }

        let mut out = Vec::new();

        for (index, element) in elements(node).iter().enumerate() {
            if is_null(element) {
                out.push(PolicyTest::default());

                continue;
            }

            let element_path = format!("{path}[{index}]");

            if element.kind() != Kind::Object {
                return Err(self.wrong_type(element, &element_path));
            }

            let mut test = PolicyTest::default();

            for field in self.fields(element, TEST_FIELDS, &element_path)? {

                if let Some(refusal) = field.refusal {

                    return Err(refusal);

                }
                let value = &members(element)[field.index].value;
                let field_path = format!("{element_path}.{}", field.name);

                match field.name {
                    "src" => test.src = self.string_field(value, &field_path)?,
                    "proto" => test.proto = self.protocol(value, &field_path)?,
                    "accept" => test.accept = self.string_array(value, &field_path)?,
                    "deny" => test.deny = self.string_array(value, &field_path)?,
                    _ => unreachable!("a tests field"),
                }
            }

            out.push(test);
        }

        Ok(out)
    }

    /// `[]SSHPolicyTest`: each element reads its own bytes (`sshtest.go:110`).
    fn ssh_tests(&mut self, node: &Node<'a>, path: &str) -> DResult<Vec<SshPolicyTest>> {
        if is_null(node) {
            return Ok(Vec::new());
        }

        if node.kind() != Kind::Array {
            return Err(self.wrong_type(node, path));
        }

        let mut out = Vec::new();

        for (index, element) in elements(node).iter().enumerate() {
            let element_path = format!("{path}[{index}]");

            self.check_duplicates(element, &element_path)?;

            if is_null(element) {
                out.push(SshPolicyTest::default());

                continue;
            }

            if element.kind() != Kind::Object {
                return Err(self.wrong_type(element, &element_path));
            }

            let mut test = SshPolicyTest::default();
            let mut src = String::new();

            for field in self.fields(element, SSH_TEST_FIELDS, &element_path)? {

                if let Some(refusal) = field.refusal {

                    return Err(refusal);

                }
                let value = &members(element)[field.index].value;
                let field_path = format!("{element_path}.{}", field.name);

                match field.name {
                    "src" => src = self.string_field(value, &field_path)?,
                    "dst" => test.dst = self.aliases(value, &field_path)?,
                    "accept" => test.accept = self.ssh_users(value, &field_path)?,
                    "deny" => test.deny = self.ssh_users(value, &field_path)?,
                    "check" => test.check = self.ssh_users(value, &field_path)?,
                    _ => unreachable!("an sshTests field"),
                }
            }

            let trimmed = src.trim();

            if !trimmed.is_empty() {
                match parse_alias(trimmed) {
                    Ok(alias) => test.src = Some(alias),
                    Err(()) => {
                        // The method's own error: at the entry.
                        return Err(self.own(
                            element,
                            format!("invalid alias format: {}", go_quote(trimmed)),
                            format!("{element_path}.src"),
                        ));
                    }
                }
            }

            out.push(test);
        }

        Ok(out)
    }

    /// A Go string field: null is `""`.
    fn string_field(&mut self, node: &Node<'a>, path: &str) -> DResult<String> {
        match string_value(node) {
            Some(text) => Ok(text.unwrap_or_default()),
            None => Err(self.wrong_type(node, path)),
        }
    }

    /// A `[]string`: null as the field is empty, a null element `""`.
    fn string_array(&mut self, node: &Node<'a>, path: &str) -> DResult<Vec<String>> {
        if is_null(node) {
            return Ok(Vec::new());
        }

        if node.kind() != Kind::Array {
            return Err(self.wrong_type(node, path));
        }

        let mut out = Vec::new();

        for (index, element) in elements(node).iter().enumerate() {
            out.push(self.string_field(element, &format!("{path}[{index}]"))?);
        }

        Ok(out)
    }

    /// A Go bool field: null is false.
    fn boolean(&mut self, node: &Node<'a>, path: &str) -> DResult<bool> {
        match node.kind() {
            Kind::Null => Ok(false),
            Kind::True => Ok(true),
            Kind::False => Ok(false),
            _ => Err(self.wrong_type(node, path)),
        }
    }

    /// A Go int field: a JSON integer, or `invalid syntax`/`value out of
    /// range` as the original's decoder reports it.
    fn int_field(&mut self, node: &Node<'a>, path: &str) -> DResult<i64> {
        match &node.value {
            Value::Literal(literal) if literal.kind == Kind::Number => {
                let text = String::from_utf8_lossy(literal.bytes);

                parse_go_int(text.trim()).map_err(|message| self.own(node, message, path))
            }
            Value::Literal(literal) if literal.kind == Kind::Null => Ok(0),
            _ => Err(self.wrong_type(node, path)),
        }
    }

    /// A Go float field.
    fn float_field(&mut self, node: &Node<'a>, path: &str) -> DResult<f64> {
        match &node.value {
            Value::Literal(literal) if literal.kind == Kind::Number => {
                let text = String::from_utf8_lossy(literal.bytes);

                match text.trim().parse::<f64>() {
                    Ok(value) if value.is_finite() => Ok(value),
                    _ => Err(self.own(node, String::from("value out of range"), path)),
                }
            }
            Value::Literal(literal) if literal.kind == Kind::Null => Ok(0.0),
            _ => Err(self.wrong_type(node, path)),
        }
    }

    /// `tailcfg.DERPMap`.
    fn derp_map(&mut self, node: &Node<'a>, path: &str) -> DResult<Option<DERPMap>> {
        if is_null(node) {
            return Ok(None);
        }

        if node.kind() != Kind::Object {
            return Err(self.wrong_type(node, path));
        }

        let mut map = DERPMap::default();

        for field in self.fields(node, DERP_MAP_FIELDS, path)? {

            if let Some(refusal) = field.refusal {

                return Err(refusal);

            }
            let value = &members(node)[field.index].value;
            let field_path = format!("{path}.{}", field.name);

            match field.name {
                "homeparams" => {
                    if !is_null(value) {
                        map.home_params = Some(self.derp_home_params(value, &field_path)?);
                    }
                }
                "regions" => {
                    if !is_null(value) {
                        map.regions = Some(self.derp_regions(value, &field_path)?);
                    }
                }
                "omitdefaultregions" => {
                    map.omit_default_regions = self.boolean(value, &field_path)?;
                }
                _ => unreachable!("a derpMap field"),
            }
        }

        Ok(Some(map))
    }

    /// `tailcfg.DERPHomeParams`.
    fn derp_home_params(&mut self, node: &Node<'a>, path: &str) -> DResult<DERPHomeParams> {
        if node.kind() != Kind::Object {
            return Err(self.wrong_type(node, path));
        }

        let mut params = DERPHomeParams::default();

        for field in self.fields(node, HOME_PARAMS_FIELDS, path)? {

            if let Some(refusal) = field.refusal {

                return Err(refusal);

            }
            let value = &members(node)[field.index].value;
            let field_path = format!("{path}.{}", field.name);

            if is_null(value) {
                continue;
            }

            if value.kind() != Kind::Object {
                return Err(self.wrong_type(value, &field_path));
            }

            let mut scores = BTreeMap::new();
            let mut ids = HashSet::new();

            for member in members(value) {
                let key = key_text(&member.name);

                if self.strip && key.starts_with('#') {
                    continue;
                }

                let score = &member.value;

                let id = parse_go_int(&key)
                    .map_err(|message| self.own(score, message, &field_path))?;

                if !ids.insert(id) {
                    return Err(self.duplicate(&member.name, &key, &field_path));
                }

                scores.insert(id.to_string(), self.float_field(score, &field_path)?);
            }

            params.region_score = Some(scores);
        }

        Ok(params)
    }

    /// `DERPMap.Regions`, `map[DERPRegionID]*DERPRegion`.
    fn derp_regions(
        &mut self,
        node: &Node<'a>,
        path: &str,
    ) -> DResult<BTreeMap<String, Option<DERPRegion>>> {
        if node.kind() != Kind::Object {
            return Err(self.wrong_type(node, path));
        }

        let mut regions = BTreeMap::new();
        let mut ids = HashSet::new();

        for member in members(node) {
            let key = key_text(&member.name);

            if self.strip && key.starts_with('#') {
                continue;
            }

            let value = &member.value;

            let id = parse_go_int(&key).map_err(|message| self.own(value, message, path))?;

            // Two spellings of one ID, as "-0" and "0", are one key.
            if !ids.insert(id) {
                return Err(self.duplicate(&member.name, &key, path));
            }

            if is_null(value) {
                regions.insert(id.to_string(), None);

                continue;
            }

            if value.kind() != Kind::Object {
                return Err(self.wrong_type(value, format!("{path}[{}]", go_quote(&key))));
            }

            let mut region = DERPRegion::default();

            for field in self.fields(value, REGION_FIELDS, path)? {

                if let Some(refusal) = field.refusal {

                    return Err(refusal);

                }
                let member = &members(value)[field.index].value;
                let field_path = format!("{path}.{}", field.name);

                match field.name {
                    "regionid" => {
                        region.region_id = DERPRegionID(self.int_field(member, &field_path)?);
                    }
                    "regioncode" => region.region_code = self.string_field(member, &field_path)?,
                    "regionname" => region.region_name = self.string_field(member, &field_path)?,
                    "latitude" => region.latitude = self.float_field(member, &field_path)?,
                    "longitude" => region.longitude = self.float_field(member, &field_path)?,
                    "avoid" => region.avoid = self.boolean(member, &field_path)?,
                    "nomeasurenohome" => {
                        region.no_measure_no_home = self.boolean(member, &field_path)?;
                    }
                    "nodes" => {
                        if !is_null(member) {
                            region.nodes = Some(self.derp_nodes(member, &field_path)?);
                        }
                    }
                    _ => unreachable!("a DERPRegion field"),
                }
            }

            regions.insert(id.to_string(), Some(region));
        }

        Ok(regions)
    }

    /// `DERPRegion.Nodes`, `[]*DERPNode`.
    fn derp_nodes(&mut self, node: &Node<'a>, path: &str) -> DResult<Vec<Option<DERPNode>>> {
        if node.kind() != Kind::Array {
            return Err(self.wrong_type(node, path));
        }

        let mut out = Vec::new();

        for (index, element) in elements(node).iter().enumerate() {
            let element_path = format!("{path}[{index}]");

            if is_null(element) {
                out.push(None);

                continue;
            }

            if element.kind() != Kind::Object {
                return Err(self.wrong_type(element, &element_path));
            }

            let mut derp_node = DERPNode::default();

            for field in self.fields(element, DERP_NODE_FIELDS, &element_path)? {

                if let Some(refusal) = field.refusal {

                    return Err(refusal);

                }
                let member = &members(element)[field.index].value;
                let field_path = format!("{element_path}.{}", field.name);

                match field.name {
                    "name" => derp_node.name = self.string_field(member, &field_path)?,
                    "regionid" => {
                        derp_node.region_id = DERPRegionID(self.int_field(member, &field_path)?);
                    }
                    "hostname" => derp_node.host_name = self.string_field(member, &field_path)?,
                    "certname" => derp_node.cert_name = self.string_field(member, &field_path)?,
                    "ipv4" => derp_node.ipv4 = self.string_field(member, &field_path)?,
                    "ipv6" => derp_node.ipv6 = self.string_field(member, &field_path)?,
                    "stunport" => derp_node.stun_port = self.int_field(member, &field_path)?,
                    "stunonly" => derp_node.stun_only = self.boolean(member, &field_path)?,
                    "derpport" => derp_node.derp_port = self.int_field(member, &field_path)?,
                    "insecurefortests" => {
                        derp_node.insecure_for_tests = self.boolean(member, &field_path)?;
                    }
                    "stuntestip" => derp_node.stun_test_ip = self.string_field(member, &field_path)?,
                    "canport80" => derp_node.can_port_80 = self.boolean(member, &field_path)?,
                    _ => unreachable!("a DERPNode field"),
                }
            }

            out.push(Some(derp_node));
        }

        Ok(out)
    }
}

/// Which list of names an [`Decoder::owners`] decode reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OwnerKind {
    /// `parseOwner`: a tag owner, which may be `autogroup:member` or
    /// `autogroup:tagged`.
    Owner,
    /// `parseAutoApprover`: a user, a group or a tag.
    AutoApprover,
}

fn zero_acl() -> Acl {
    Acl {
        action: None,
        protocol: Protocol(String::new()),
        sources: Vec::new(),
        destinations: Vec::new(),
    }
}

fn is_null(node: &Node<'_>) -> bool {
    node.kind() == Kind::Null
}

fn elements<'n, 'a>(node: &'n Node<'a>) -> &'n [Node<'a>] {
    match &node.value {
        Value::Array(array) => &array.elements,
        _ => &[],
    }
}

fn members<'n, 'a>(node: &'n Node<'a>) -> &'n [Member<'a>] {
    match &node.value {
        Value::Object(object) => &object.members,
        _ => &[],
    }
}

fn key_text(node: &Node<'_>) -> String {
    match &node.value {
        Value::Literal(literal) => literal.as_text().unwrap_or_default(),
        _ => String::new(),
    }
}

/// `json.Unmarshal(b, &s)`: `Some(Some(s))` for a string, `Some(None)` for
/// null, `None` for any other value.
fn string_value(node: &Node<'_>) -> Option<Option<String>> {
    match &node.value {
        Value::Literal(literal) if literal.kind == Kind::String => literal.as_text().map(Some),
        Value::Literal(literal) if literal.kind == Kind::Null => Some(None),
        _ => None,
    }
}

/// Go's `%T` of a value decoded into `any`.
fn go_type(node: &Node<'_>) -> &'static str {
    match node.kind() {
        Kind::Null => "<nil>",
        Kind::True | Kind::False => "bool",
        Kind::Number => "float64",
        Kind::String => "string",
        Kind::Object => "map[string]interface {}",
        Kind::Array => "[]interface {}",
    }
}

/// Which rule of `Tag.Validate` (`types.go:799`) the name breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TagError {
    /// Not `tag:` at all.
    Prefix,
    /// Nothing, or not a letter, after `tag:`.
    Letter,
}

const ERR_TAG_NAME: &str = "tag names must start with a letter, after 'tag:'";

fn tag_validate(text: &str) -> Result<(), TagError> {
    if !is_tag(text) {
        return Err(TagError::Prefix);
    }

    let first = text.strip_prefix("tag:").and_then(|rest| rest.bytes().next());

    match first {
        Some(first) if first.is_ascii_alphabetic() => Ok(()),
        _ => Err(TagError::Letter),
    }
}

/// `parseOwner` (`types.go:1628`).
fn parse_owner(text: &str) -> Result<Owner, ()> {
    if is_user(text) {
        return Ok(Owner::User(Username(text.to_owned())));
    }
    if is_group(text) {
        return Ok(Owner::Group(Group(text.to_owned())));
    }
    if is_tag(text) {
        return Ok(Owner::Tag(Tag(text.to_owned())));
    }
    if matches!(text, "autogroup:member" | "autogroup:tagged") {
        return Ok(Owner::AutoGroup(AutoGroup(text.to_owned())));
    }

    Err(())
}

/// `parseAlias` (`types.go:1375`), in the original's order.
fn parse_alias(text: &str) -> Result<Alias, ()> {
    if let Ok(prefix) = parse_string_prefix(text) {
        return Ok(Alias::Prefix(prefix));
    }
    if text == "*" {
        return Ok(Alias::Wildcard);
    }
    if is_user(text) {
        return Ok(Alias::User(Username(text.to_owned())));
    }
    if is_group(text) {
        return Ok(Alias::Group(Group(text.to_owned())));
    }
    if is_tag(text) {
        return Ok(Alias::Tag(Tag(text.to_owned())));
    }
    if is_autogroup(text) {
        return Ok(Alias::AutoGroup(AutoGroup(text.to_owned())));
    }
    if is_host(text) {
        return Ok(Alias::Host(Host(text.to_owned())));
    }

    Err(())
}

/// `Alias.Validate` as `AliasWithPorts.UnmarshalJSON` asks it of a
/// destination.
fn alias_validate(alias: &Alias) -> Option<String> {
    match alias {
        Alias::Tag(tag) => tag_validate(tag.as_str())
            .err()
            .map(|_| String::from(ERR_TAG_NAME)),
        Alias::AutoGroup(autogroup) if !autogroup.is_known() => Some(format!(
            "invalid autogroup: got {}, must be one of [autogroup:internet autogroup:member autogroup:nonroot autogroup:tagged autogroup:self autogroup:danger-all]",
            go_quote(autogroup.as_str())
        )),
        _ => None,
    }
}

/// `AliasWithPorts.UnmarshalJSON` (`types.go:1201`) for a string: the
/// destination and its ports, refused in the original's words.
pub(crate) fn parse_alias_with_ports(text: &str) -> Result<AliasWithPorts, String> {
    if !text.contains(':') {
        return Err(String::from("hostport must contain a colon"));
    }

    let (destination, ports_part) = split_destination_and_port(text)?
        .ok_or_else(|| String::from("hostport must contain a colon"))?;

    let ports = parse_port_range(&ports_part).map_err(|error| {
        format!(
            "dst={}: port range {}: {}",
            go_quote(text),
            go_quote(&ports_part),
            error.message()
        )
    })?;

    let alias = parse_alias(&destination)
        .map_err(|()| format!("invalid alias format: {}", go_quote(&destination)))?;

    if let Some(message) = alias_validate(&alias) {
        return Err(message);
    }

    Ok(AliasWithPorts { alias, ports })
}

/// `Prefix.parseString` (`types.go:951`): an address at its whole width, or
/// a prefix that carries its `/`.
pub(crate) fn parse_string_prefix(text: &str) -> Result<Prefix, String> {
    if !text.contains('/') {
        let address = go_parse_addr(text)?;

        return Ok(Prefix::from_parts(
            address,
            match address {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            },
        ));
    }

    go_parse_prefix(text)
}

/// `Protocol.validate` (`types.go:2141`), as a sentence.
fn protocol_validate(text: &str) -> Result<(), String> {
    if matches!(
        text,
        "" | "icmp"
            | "igmp"
            | "ipv4"
            | "ip-in-ip"
            | "tcp"
            | "egp"
            | "igp"
            | "udp"
            | "gre"
            | "esp"
            | "ah"
            | "sctp"
            | "ipv6-icmp"
            | "fc"
    ) {
        return Ok(());
    }

    if text == "*" {
        return Err(String::from(
            "proto name \"*\" not known; use protocol number 0-255 or protocol name (icmp, tcp, udp, etc.)",
        ));
    }

    if text == "0" || (text.len() > 1 && text.starts_with('0')) {
        return Err(format!(
            "leading 0 not permitted in protocol number: {}",
            go_quote(text)
        ));
    }

    let Some(number) = parse_go_atoi(text) else {
        return Err(format!(
            "invalid protocol number: {} must be a known protocol name or valid protocol number 0-255",
            go_quote(text)
        ));
    };

    if !(0..=255).contains(&number) {
        return Err(format!("protocol number out of range (0-255): {number}"));
    }

    Ok(())
}

/// `ProtocolNumberToName` (`types.go:2205`).
fn protocol_number_name(number: i64) -> Option<&'static str> {
    Some(match number {
        1 => "icmp",
        2 => "igmp",
        4 => "ipv4",
        6 => "tcp",
        8 => "egp",
        9 => "igp",
        17 => "udp",
        47 => "gre",
        50 => "esp",
        51 => "ah",
        58 => "ipv6-icmp",
        132 => "sctp",
        133 => "fc",
        _ => return None,
    })
}

/// `splitDestinationAndPort` (`utils.go:35`), with the original's errors as
/// sentences; `Ok(None)` when there is no colon.
fn split_destination_and_port(input: &str) -> Result<Option<(String, String)>, String> {
    let mut text = input.to_owned();

    if let Some(rest) = input.strip_prefix('[') {
        let Some(close) = rest.find(']') else {
            return Err(String::from(
                "square brackets are only valid around IPv6 addresses",
            ));
        };

        let host = &rest[..close];
        let after = &rest[close + 1..];

        // Brackets are for an IPv6 address only: an IPv4 one parses and is
        // still refused, naming the host as the original does.
        if !go_parse_addr(host).is_ok_and(|address| address.is_ipv6()) {
            return Err(format!(
                "square brackets are only valid around IPv6 addresses: {}",
                go_quote(host)
            ));
        }

        if !(after.starts_with(':') || after.starts_with('/')) {
            return Err(format!(
                "square brackets are only valid around IPv6 addresses: {}",
                go_quote(input)
            ));
        }

        text = format!("{host}{after}");
    }

    let Some((destination, ports)) = text.rsplit_once(':') else {
        return Ok(None);
    };

    if destination.is_empty() {
        return Err(String::from("input cannot start with a colon character"));
    }
    if ports.is_empty() {
        return Err(String::from("input cannot end with a colon character"));
    }

    Ok(Some((destination.to_owned(), ports.to_owned())))
}

/// An integer as the original's decoder reads one, from a number token or a
/// map key: a JSON integer, else `invalid syntax`; too large is `value out of
/// range`.
fn parse_go_int(text: &str) -> Result<i64, String> {
    let digits = text.strip_prefix('-').unwrap_or(text);

    if digits.is_empty()
        || !digits.bytes().all(|byte| byte.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
    {
        return Err(String::from("invalid syntax"));
    }

    text.parse::<i64>().map_err(|_| String::from("value out of range"))
}

fn addr_error(input: &str, message: &str, at: &str) -> String {
    if at.is_empty() {
        format!("ParseAddr({}): {message}", go_quote(input))
    } else {
        format!("ParseAddr({}): {message} (at {})", go_quote(input), go_quote(at))
    }
}

/// `netip.ParseAddr` (`netip.go:114`), with its errors; a zone is dropped,
/// as no type of this port holds one.
fn go_parse_addr(s: &str) -> Result<IpAddr, String> {
    match s.bytes().find(|byte| matches!(byte, b'.' | b':' | b'%')) {
        Some(b'.') => go_parse_ipv4(s).map(IpAddr::V4),
        Some(b':') => go_parse_ipv6(s).map(IpAddr::V6),
        Some(b'%') => Err(addr_error(s, "missing IPv6 address", "")),
        _ => Err(addr_error(s, "unable to parse IP", "")),
    }
}

/// `netip.ParsePrefix` (`netip.go:1358`), with its errors.
fn go_parse_prefix(s: &str) -> Result<Prefix, String> {
    let Some((address_before_slash, bits)) = s.rsplit_once('/') else {
        return Err(format!("netip.ParsePrefix({}): no '/'", go_quote(s)));
    };

    let address = go_parse_addr(address_before_slash)
        .map_err(|error| format!("netip.ParsePrefix({}): {error}", go_quote(s)))?;

    // IPv6 zones are not allowed: https://go.dev/issue/51899. The address is
    // parsed with its zone dropped, so the zone is looked for in the text.
    if address.is_ipv6() && address_before_slash.contains('%') {
        return Err(format!(
            "netip.ParsePrefix({}): IPv6 zones cannot be present in a prefix",
            go_quote(s)
        ));
    }
    let max_bits = match address {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };

    // `strconv.Atoi` takes a sign and leading zeroes; a prefix does not.
    if bits.len() > 1 && !bits.starts_with(|c: char| ('1'..='9').contains(&c)) {
        return Err(format!(
            "netip.ParsePrefix({}): bad bits after slash: {}",
            go_quote(s),
            go_quote(bits)
        ));
    }

    let Some(bits) = parse_go_atoi(bits) else {
        return Err(format!(
            "netip.ParsePrefix({}): bad bits after slash: {}",
            go_quote(s),
            go_quote(bits)
        ));
    };

    if bits < 0 || bits > i64::from(max_bits) {
        return Err(format!(
            "netip.ParsePrefix({}): prefix length out of range",
            go_quote(s)
        ));
    }

    Ok(Prefix::from_parts(
        address,
        u8::try_from(bits).unwrap_or(max_bits),
    ))
}

/// `parseIPv4` (`netip.go:198`).
fn go_parse_ipv4(s: &str) -> Result<Ipv4Addr, String> {
    let mut fields = [0_u8; 4];

    parse_ipv4_fields(s, 0, s.len(), &mut fields)?;

    Ok(Ipv4Addr::from(fields))
}

/// `parseIPv4Fields` (`netip.go:153`).
fn parse_ipv4_fields(input: &str, off: usize, end: usize, fields: &mut [u8]) -> Result<(), String> {
    let s = &input[off..end];
    let bytes = s.as_bytes();
    let (mut val, mut pos) = (0_u32, 0_usize);
    let mut dig_len = 0;

    for i in 0..bytes.len() {
        let c = bytes[i];

        if c.is_ascii_digit() {
            if dig_len == 1 && val == 0 {
                return Err(addr_error(input, "IPv4 field has octet with leading zero", ""));
            }

            val = val * 10 + u32::from(c - b'0');
            dig_len += 1;

            if val > 255 {
                return Err(addr_error(input, "IPv4 field has value >255", ""));
            }
        } else if c == b'.' {
            if i == 0 || i == bytes.len() - 1 || bytes[i - 1] == b'.' {
                return Err(addr_error(
                    input,
                    "IPv4 field must have at least one digit",
                    &s[i..],
                ));
            }

            if pos == 3 {
                return Err(addr_error(input, "IPv4 address too long", ""));
            }

            fields[pos] = val as u8;
            pos += 1;
            val = 0;
            dig_len = 0;
        } else {
            return Err(addr_error(input, "unexpected character", &s[i..]));
        }
    }

    if pos < 3 {
        return Err(addr_error(input, "IPv4 address too short", ""));
    }

    fields[3] = val as u8;

    Ok(())
}

/// `parseIPv6` (`netip.go:208`).
#[allow(clippy::too_many_lines)] // the original's, line for line
fn go_parse_ipv6(input: &str) -> Result<Ipv6Addr, String> {
    let mut s = input;
    let mut zone = "";

    if let Some(i) = s.find('%') {
        zone = &s[i + 1..];
        s = &s[..i];

        if zone.is_empty() {
            return Err(addr_error(input, "zone must be a non-empty string", ""));
        }
    }

    let mut ip = [0_u8; 16];
    let mut ellipsis: isize = -1;

    if s.len() >= 2 && s.starts_with("::") {
        ellipsis = 0;
        s = &s[2..];

        if s.is_empty() {
            return Ok(Ipv6Addr::UNSPECIFIED);
        }
    }

    let mut i = 0_usize;

    while i < 16 {
        let bytes = s.as_bytes();
        let mut off = 0_usize;
        let mut acc = 0_u32;

        while off < bytes.len() {
            let c = bytes[off];

            let digit = match c {
                b'0'..=b'9' => u32::from(c - b'0'),
                b'a'..=b'f' => u32::from(c - b'a' + 10),
                b'A'..=b'F' => u32::from(c - b'A' + 10),
                _ => break,
            };

            acc = (acc << 4) + digit;
            off += 1;

            if off > 4 {
                return Err(addr_error(
                    input,
                    "each group must have 4 or less digits",
                    s,
                ));
            }

            if acc > 0xffff {
                return Err(addr_error(input, "IPv6 field has value >=2^16", s));
            }
        }

        if off == 0 {
            return Err(addr_error(
                input,
                "each colon-separated field must have at least one digit",
                s,
            ));
        }

        if off < bytes.len() && bytes[off] == b'.' {
            if ellipsis < 0 && i != 12 {
                return Err(addr_error(
                    input,
                    "embedded IPv4 address must replace the final 2 fields of the address",
                    s,
                ));
            }

            if i + 4 > 16 {
                return Err(addr_error(
                    input,
                    "too many hex fields to fit an embedded IPv4 at the end of the address",
                    s,
                ));
            }

            let end = input.len() - if zone.is_empty() { 0 } else { zone.len() + 1 };

            parse_ipv4_fields(input, end - s.len(), end, &mut ip[i..i + 4])?;
            s = "";
            i += 4;

            break;
        }

        ip[i] = (acc >> 8) as u8;
        ip[i + 1] = acc as u8;
        i += 2;

        s = &s[off..];

        if s.is_empty() {
            break;
        }

        let bytes = s.as_bytes();

        if bytes[0] != b':' {
            return Err(addr_error(input, "unexpected character, want colon", s));
        } else if s.len() == 1 {
            return Err(addr_error(input, "colon must be followed by more characters", s));
        }

        s = &s[1..];

        if s.as_bytes()[0] == b':' {
            if ellipsis >= 0 {
                return Err(addr_error(input, "multiple :: in address", s));
            }

            ellipsis = i as isize;
            s = &s[1..];

            if s.is_empty() {
                break;
            }
        }
    }

    if !s.is_empty() {
        return Err(addr_error(input, "trailing garbage after address", s));
    }

    if i < 16 {
        if ellipsis < 0 {
            return Err(addr_error(input, "address string too short", ""));
        }

        let n = 16 - i;
        let ellipsis = ellipsis as usize;

        for j in (ellipsis..i).rev() {
            ip[j + n] = ip[j];
        }

        for byte in &mut ip[ellipsis..ellipsis + n] {
            *byte = 0;
        }
    } else if ellipsis >= 0 {
        return Err(addr_error(
            input,
            "the :: must expand to at least one field of zeros",
            "",
        ));
    }

    Ok(Ipv6Addr::from(ip))
}
