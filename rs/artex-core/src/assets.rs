//! Asset types, search expressions and interception policy.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// JSON values without tying the domain crate to a particular JSON codec.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AssetValue {
    Null,
    Bool(bool),
    Signed(i64),
    Unsigned(u64),
    Float(f64),
    String(String),
    Array(Vec<Self>),
    Object(BTreeMap<String, Self>),
}

pub type AssetObject = BTreeMap<String, AssetValue>;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Asset {
    pub id: i64,
    #[serde(rename = "type")]
    pub typ: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub company_id: Option<i64>,
    pub task_ids: Vec<i64>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub domain: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub root_domain: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ip: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub c_segment: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<i64>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub icp: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub bound_domains: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub open_ports: Vec<AssetObject>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub record_type: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub record_value: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub bundle_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub app_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub category: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub app_description: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub app_icp: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub url: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub service_type: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub service_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub favicon_mmh3: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_code: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_length: Option<i64>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub page_title: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub technologies: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub auth: Vec<AssetObject>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub method: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub params: Vec<AssetObject>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: AssetObject,
    pub last_seen: DateTime<Utc>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub task_source: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub task_source_summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_source_node_id: Option<i64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthItem {
    #[serde(rename = "type", skip_serializing_if = "String::is_empty")]
    pub typ: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub password: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub token: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ParamItem {
    pub location: String,
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub value: String,
    #[serde(rename = "type", skip_serializing_if = "String::is_empty")]
    pub typ: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PortService {
    pub port: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub service: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AssetInterceptRule {
    pub id: i64,
    pub enabled: bool,
    pub kind: String,
    pub pattern: String,
    pub note: String,
    pub builtin: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub action: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expr {
    pub field: String,
    pub op: String,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AstNode {
    And(Vec<Self>),
    Or(Vec<Self>),
    Leaf(Expr),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DslArg {
    Text(String),
    Integer(i64),
}

pub const MAX_TASK_ASSET_MUTATION_COUNT: usize = 100;
pub const MAX_TASK_ASSET_SUMMARY_RUNES: usize = 500;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpsertRootDomainReq {
    pub domain: String,
    pub icp: String,
    pub task_id: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpsertIpReq {
    pub ip: String,
    pub bound_domains: Vec<String>,
    pub open_ports: Vec<PortService>,
    pub task_id: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpsertSubdomainReq {
    pub domain: String,
    pub record_type: String,
    pub record_value: Vec<String>,
    pub icp: String,
    pub task_id: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpsertAppReq {
    pub name: String,
    pub bundle_id: String,
    pub category: String,
    pub description: String,
    pub icp: String,
    pub company_id: Option<i64>,
    pub task_id: i64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct UpsertHttpServiceReq {
    pub url: String,
    pub technologies: Vec<String>,
    pub status_code: Option<i64>,
    pub content_length: Option<i64>,
    pub page_title: String,
    pub favicon_mmh3: String,
    pub auth: Vec<AssetObject>,
    pub ip: String,
    pub task_id: i64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct UpsertOtherServiceReq {
    pub domain: String,
    pub ip: String,
    pub port: i64,
    pub service_name: String,
    pub auth: Vec<AssetObject>,
    pub task_id: i64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct UpsertEndpointReq {
    pub url: String,
    pub method: String,
    pub params: Vec<AssetObject>,
    pub ip: String,
    pub task_id: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskAssetMutation {
    pub requested: i64,
    pub attached: i64,
    pub existing: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskAssetScopeMutation {
    pub requested: i64,
    pub assets_linked: i64,
    pub assets_existing: i64,
    pub scopes_added: i64,
    pub scopes_existing: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntentAsset {
    pub intent_id: i64,
    pub asset_id: i64,
    #[serde(rename = "type")]
    pub typ: String,
    pub label: String,
    pub source: String,
    pub source_summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_node_id: Option<i64>,
    pub source_task_id: i64,
    pub inherited: bool,
}

/// Minimal task scope projection for asset context reads; this is not a
/// dependency on the task-scope cluster's storage API.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskScope {
    pub id: i64,
    pub task_id: i64,
    pub kind: String,
    pub company_id: Option<i64>,
    pub company_name: String,
    pub domain: String,
    pub net: String,
    pub value: String,
    pub source: String,
    pub reason: String,
    pub expanded: bool,
    pub approved_by_operator: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageAsset {
    pub id: i64,
    #[serde(rename = "type")]
    pub typ: String,
    pub label: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageByType {
    #[serde(rename = "type")]
    pub typ: String,
    pub total: i64,
    pub tested: i64,
}

/// Source-aware aggregate only; ledger and frontier are separate views.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Coverage {
    pub enabled: bool,
    pub scope_rows: i64,
    pub denominator: i64,
    pub tested: i64,
    pub pct: Option<f64>,
    pub by_type: Vec<CoverageByType>,
}

pub const DSL_MAX_LEN: usize = 4096;
pub const DSL_MAX_DEPTH: usize = 32;

#[derive(Clone, Copy)]
enum Field {
    Text(&'static str),
    Number(&'static str),
    Array(&'static str),
    Task,
}

fn field(name: &str) -> Option<Field> {
    use Field::*;
    Some(match name {
        "domain" => Text("domain"),
        "root_domain" => Text("root_domain"),
        "ip" => Text("ip"),
        "url" => Text("url"),
        "title" | "page_title" => Text("page_title"),
        "icp" => Text("icp"),
        "service_name" => Text("service_name"),
        "app_name" => Text("app_name"),
        "bundle_id" => Text("bundle_id"),
        "category" => Text("category"),
        "app_icp" => Text("app_icp"),
        "method" => Text("method"),
        "service_type" => Text("service_type"),
        "record_type" => Text("record_type"),
        "port" => Number("port"),
        "status" | "status_code" => Number("status_code"),
        "company_id" => Number("company_id"),
        "task_id" => Task,
        "tech" | "technology" | "technologies" => Array("technologies"),
        _ => return None,
    })
}

#[derive(Debug, PartialEq, Eq)]
enum Token {
    And,
    Or,
    Open,
    Close,
    Clause(Expr),
}

fn is_token_space(b: u8) -> bool {
    // The Go lexer checks each byte as a rune, not each UTF-8 character.
    // Keep cursor boundaries valid in UTF-8 while honoring ASCII delimiters.
    b.is_ascii_whitespace() || b == 0x0b
}

fn read_token(input: &str) -> (&str, usize) {
    if let Some(quoted) = input.strip_prefix('"') {
        return match quoted.find('"') {
            Some(end) => (&quoted[..end], end + 2),
            None => (quoted, input.len()),
        };
    }
    let end = input
        .bytes()
        .position(|b| is_token_space(b) || b == b'(' || b == b')')
        .unwrap_or(input.len());
    (&input[..end], end)
}

fn read_field(input: &str) -> Option<(Expr, usize)> {
    let first = input.as_bytes().first()?;
    if !first.is_ascii_alphabetic() && *first != b'_' {
        return None;
    }
    let end = input
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
        .count();
    let name = input[..end].to_ascii_lowercase();
    field(&name)?;
    let rest = &input[end..];
    let op = ["==", "!=", ">=", "<=", "=", ">", "<"]
        .into_iter()
        .find(|op| rest.starts_with(op))?;
    let (value, n) = read_token(&rest[op.len()..]);
    (n > 0).then(|| {
        (
            Expr {
                field: name,
                op: op.into(),
                value: value.into(),
            },
            end + op.len() + n,
        )
    })
}

fn tokenize(mut input: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    loop {
        input = input.trim_start_matches(|c: char| c.is_ascii() && is_token_space(c as u8));
        match input.as_bytes().first() {
            None => return tokens,
            Some(b'(') => {
                tokens.push(Token::Open);
                input = &input[1..];
            }
            Some(b')') => {
                tokens.push(Token::Close);
                input = &input[1..];
            }
            _ => {
                if let Some((expr, n)) = read_field(input) {
                    tokens.push(Token::Clause(expr));
                    input = &input[n..];
                } else {
                    let (word, n) = read_token(input);
                    if word.eq_ignore_ascii_case("and") {
                        tokens.push(Token::And);
                    } else if word.eq_ignore_ascii_case("or") {
                        tokens.push(Token::Or);
                    } else if !word.is_empty() {
                        tokens.push(Token::Clause(Expr {
                            field: String::new(),
                            op: "=".into(),
                            value: word.into(),
                        }));
                    }
                    input = &input[n..];
                }
            }
        }
    }
}

struct Parser(std::iter::Peekable<std::vec::IntoIter<Token>>);

impl Parser {
    fn chain(&mut self, depth: usize, and: bool) -> Result<AstNode, String> {
        let operand = if and { Self::atom } else { Self::and };
        let first = operand(self, depth)?;
        let sep = if and { Token::And } else { Token::Or };
        if self.0.peek() != Some(&sep) {
            return Ok(first);
        }
        let mut children = vec![first];
        while self.0.peek() == Some(&sep) {
            self.0.next();
            children.push(operand(self, depth)?);
        }
        Ok(if and {
            AstNode::And(children)
        } else {
            AstNode::Or(children)
        })
    }

    fn and(&mut self, depth: usize) -> Result<AstNode, String> {
        self.chain(depth, true)
    }

    fn atom(&mut self, depth: usize) -> Result<AstNode, String> {
        match self.0.next() {
            Some(Token::Clause(expr)) => Ok(AstNode::Leaf(expr)),
            Some(Token::Open) if depth == DSL_MAX_DEPTH => {
                Err("DSL syntax error: nested parentheses too deep".into())
            }
            Some(Token::Open) => {
                let node = self.chain(depth + 1, false)?;
                if self.0.next() == Some(Token::Close) {
                    Ok(node)
                } else {
                    Err("DSL syntax error: missing closing parenthesis ')'".into())
                }
            }
            None => Err("DSL syntax error: incomplete expression".into()),
            Some(token) => Err(format!("DSL syntax error: unexpected token {token:?}")),
        }
    }
}

/// Parse the DSL without consulting a database. AND binds more tightly than OR.
pub fn parse_dsl(input: &str) -> Result<Option<AstNode>, String> {
    if input.trim().is_empty() {
        return Ok(None);
    }
    if input.len() > DSL_MAX_LEN {
        return Err("DSL query is too long".into());
    }
    let mut parser = Parser(tokenize(input).into_iter().peekable());
    let node = parser.chain(0, false)?;
    if let Some(token) = parser.0.next() {
        return Err(format!("DSL syntax error: unexpected content {token:?}"));
    }
    Ok(Some(node))
}

struct WhereBuilder {
    args: Vec<DslArg>,
    base: usize,
    postgres: bool,
}

impl WhereBuilder {
    fn bind(&mut self, arg: DslArg) -> String {
        self.args.push(arg);
        format!("${}", self.base + self.args.len())
    }

    fn like(&self, col: &str, arg: &str, inverse: bool) -> String {
        match (self.postgres, inverse) {
            (true, false) => format!("{col} ILIKE {arg}"),
            (true, true) => format!("{col} NOT ILIKE {arg}"),
            (false, false) => format!("{col} LIKE {arg} ESCAPE '\\'"),
            (false, true) => format!("{col} NOT LIKE {arg} ESCAPE '\\'"),
        }
    }

    fn array_fuzzy(&self, col: &str, arg: &str) -> String {
        let table = if self.postgres {
            format!("unnest({col}) AS t(v)")
        } else {
            format!("json_each({col})")
        };
        let predicate = self.like(if self.postgres { "v" } else { "value" }, arg, false);
        format!("EXISTS (SELECT 1 FROM {table} WHERE {predicate})")
    }

    fn array_eq(&self, col: &str, arg: &str, inverse: bool) -> String {
        let clause = if self.postgres {
            format!("{arg} = ANY({col})")
        } else {
            format!("EXISTS (SELECT 1 FROM json_each({col}) WHERE value = {arg})")
        };
        if inverse {
            format!("NOT ({clause})")
        } else {
            clause
        }
    }

    fn build(&mut self, node: &AstNode) -> Result<String, String> {
        match node {
            AstNode::Leaf(expr) => self.leaf(expr),
            AstNode::And(children) | AstNode::Or(children) => {
                if children.is_empty() {
                    return Err("DSL expression has no operands".into());
                }
                let is_or = matches!(node, AstNode::Or(_));
                let sql = children
                    .iter()
                    .map(|child| self.build(child).map(|sql| format!("({sql})")))
                    .collect::<Result<Vec<_>, _>>()?
                    .join(if is_or { " OR " } else { " AND " });
                Ok(if is_or { format!("({sql})") } else { sql })
            }
        }
    }

    fn leaf(&mut self, expr: &Expr) -> Result<String, String> {
        let name = expr.field.to_ascii_lowercase();
        let op = expr.op.as_str();
        let value = &expr.value;
        let fuzzy = || DslArg::Text(format!("%{value}%"));
        let exact = || DslArg::Text(value.clone());
        if name.is_empty() {
            let arg = self.bind(fuzzy());
            let parts = [
                "domain",
                "root_domain",
                "ip",
                "url",
                "page_title",
                "icp",
                "service_name",
                "app_name",
                "app_description",
            ]
            .into_iter()
            .map(|col| self.like(col, &arg, false))
            .chain(
                ["technologies", "bound_domains"]
                    .into_iter()
                    .map(|col| self.array_fuzzy(col, &arg)),
            )
            .collect::<Vec<_>>();
            return Ok(format!("({})", parts.join(" OR ")));
        }
        let unsupported = || format!("field {name} does not support operator {op}");
        Ok(
            match field(&name).ok_or_else(|| format!("unknown field: {name}"))? {
                Field::Number(col) => {
                    let n = value
                        .parse::<i64>()
                        .map_err(|_| format!("field {name} requires an integer value: {value}"))?;
                    let sql_op = match op {
                        "==" | "=" => "=",
                        "!=" => "IS DISTINCT FROM",
                        "<" | "<=" | ">" | ">=" if col != "company_id" => op,
                        _ => return Err(unsupported()),
                    };
                    format!("{col} {sql_op} {}", self.bind(DslArg::Integer(n)))
                }
                Field::Task => {
                    let n = value
                        .parse::<i64>()
                        .map_err(|_| format!("task_id requires an integer value: {value}"))?;
                    if !matches!(op, "=" | "==" | "!=") {
                        return Err(unsupported());
                    }
                    let arg = self.bind(DslArg::Integer(n));
                    self.array_eq("task_ids", &arg, op == "!=")
                }
                Field::Array(col) => match op {
                    "==" | "!=" => {
                        let arg = self.bind(exact());
                        self.array_eq(col, &arg, op == "!=")
                    }
                    "=" => {
                        let arg = self.bind(fuzzy());
                        self.array_fuzzy(col, &arg)
                    }
                    _ => return Err(unsupported()),
                },
                Field::Text(col) => match op {
                    "==" => format!("{col} = {}", self.bind(exact())),
                    "=" | "!=" => {
                        let arg = self.bind(fuzzy());
                        let sql = self.like(col, &arg, op == "!=");
                        if op == "!=" {
                            format!("({col} IS NULL OR {sql})")
                        } else {
                            sql
                        }
                    }
                    _ => return Err(unsupported()),
                },
            },
        )
    }
}

/// Compile a tree to parameterized SQL, reserving `base` leading binds.
/// SQLite assets use JSON text columns where PostgreSQL uses native arrays.
pub fn build_dsl_where(
    node: Option<&AstNode>,
    base: usize,
    postgres: bool,
) -> Result<(String, Vec<DslArg>), String> {
    let mut builder = WhereBuilder {
        args: Vec::new(),
        base,
        postgres,
    };
    let sql = match node {
        Some(node) => builder.build(node)?,
        None => "1=1".into(),
    };
    Ok((sql, builder.args))
}

pub fn validate_dsl(input: &str) -> Result<(), String> {
    build_dsl_where(parse_dsl(input)?.as_ref(), 0, true).map(|_| ())
}

/// Case and trailing-dot canonicalization. IDNA lookup equivalence requires
/// wiring an IDNA implementation into artex-core before using this for IDNs.
pub fn canonical_intercept_domain(s: &str) -> String {
    let lower = s.trim().to_lowercase();
    match lower.strip_suffix('.') {
        Some(domain) => domain.to_owned(),
        None => lower,
    }
}

pub fn valid_intercept_domain(s: &str) -> Result<String, String> {
    if s.trim()
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("contains whitespace or a control character".into());
    }
    let domain = canonical_intercept_domain(s);
    if domain.is_empty() {
        return Err("empty domain".into());
    }
    if canonical_intercept_ip(&domain).is_some() {
        return Err("is an IP address (use exact_ip or cidr)".into());
    }
    let labels: Vec<_> = domain.split('.').collect();
    if labels.contains(&"") {
        return Err("has an empty label (leading, doubled or extra trailing dot)".into());
    }
    if labels.len() < 2 {
        return Err("is a single label, not a domain (e.g. example.com)".into());
    }
    if labels
        .last()
        .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err("looks like an IP address (use exact_ip or cidr)".into());
    }
    if domain.contains(['*', '/', ':']) {
        return Err("contains a URL or wildcard character (*, / or :)".into());
    }
    if !domain.is_ascii() || labels.iter().any(|l| l.starts_with("xn--")) {
        return Err("internationalized domain validation requires IDNA support".into());
    }
    Ok(domain)
}

pub fn valid_fuzzy_domain_pattern(s: &str) -> Result<String, String> {
    let trimmed = s.trim();
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("contains whitespace or a control character".into());
    }
    if trimmed.contains("..") {
        return Err("has an empty label (doubled dot)".into());
    }
    let domain = canonical_intercept_domain(trimmed);
    if domain.is_empty() {
        return Err("empty domain".into());
    }
    if !domain.is_ascii() || domain.split('.').any(|l| l.starts_with("xn--")) {
        return Err("internationalized domain validation requires IDNA support".into());
    }
    Ok(domain)
}

fn suffix_domain(s: &str) -> &str {
    let s = s.trim();
    s.strip_prefix("*.")
        .or_else(|| s.strip_prefix('.'))
        .unwrap_or(s)
}

pub fn domain_suffix_pattern(s: &str) -> String {
    canonical_intercept_domain(suffix_domain(s))
}

pub fn valid_domain_suffix_pattern(s: &str) -> Result<String, String> {
    valid_intercept_domain(suffix_domain(s))
}

fn parse_intercept_ip(s: &str) -> Option<IpAddr> {
    let s = s.trim();
    if let Some((address, zone)) = s.split_once('%') {
        if zone.is_empty() {
            return None;
        }
        return address
            .parse::<Ipv6Addr>()
            .ok()
            .map(|ip| IpAddr::V6(ip).to_canonical());
    }
    s.parse::<IpAddr>().ok().map(|ip| ip.to_canonical())
}

pub fn canonical_intercept_ip(s: &str) -> Option<String> {
    parse_intercept_ip(s).map(|ip| ip.to_string())
}

#[derive(Clone, Copy)]
struct Network(IpAddr, u32);

impl Network {
    fn parse(s: &str) -> Option<Self> {
        let (address, prefix) = s.split_once('/')?;
        let address = address.parse::<IpAddr>().ok()?;
        let prefix = prefix.parse().ok()?;
        (prefix <= if address.is_ipv4() { 32 } else { 128 }).then_some(Self(address, prefix))
    }

    fn contains(self, candidate: IpAddr) -> bool {
        match (self.0, candidate) {
            (IpAddr::V4(base), IpAddr::V4(ip)) => {
                self.1 == 0 || (u32::from(base) ^ u32::from(ip)) >> (32 - self.1) == 0
            }
            (IpAddr::V6(base), ip) => {
                let ip = match (base.to_ipv4_mapped(), ip) {
                    (Some(_), IpAddr::V4(ip)) => ip.to_ipv6_mapped(),
                    (_, IpAddr::V6(ip)) => ip,
                    _ => return false,
                };
                self.1 == 0 || (u128::from(base) ^ u128::from(ip)) >> (128 - self.1) == 0
            }
            _ => false,
        }
    }
}

pub fn asset_intercept_kind_label(kind: &str) -> &str {
    match kind {
        "exact_domain" => "Domain (exact)",
        "exact_ip" => "IP (exact)",
        "exact_url" => "URL (exact)",
        "domain_suffix" => "Domain (suffix)",
        "fuzzy_domain" => "Domain (fuzzy)",
        "fuzzy_ip" => "IP (fuzzy)",
        "fuzzy_url" => "URL (fuzzy)",
        "cidr" => "CIDR range",
        _ => kind,
    }
}

impl AssetInterceptRule {
    pub fn reason(&self) -> String {
        let mut reason = format!(
            "Matched asset interception rule [{}: {}]",
            asset_intercept_kind_label(&self.kind),
            self.pattern
        );
        let note = self.note.trim();
        if !note.is_empty() {
            reason.push_str(&format!(" ({note})"));
        }
        reason
    }

    fn matched<'a>(
        &self,
        domains: &[&'a str],
        ips: &[&'a str],
        urls: &[&'a str],
    ) -> Option<&'a str> {
        let pattern = self.pattern.trim();
        if pattern.is_empty() {
            return None;
        }
        match self.kind.as_str() {
            "exact_domain" | "domain_suffix" | "fuzzy_domain" => {
                let want = if self.kind == "domain_suffix" {
                    domain_suffix_pattern(pattern)
                } else {
                    canonical_intercept_domain(pattern)
                };
                if want.is_empty() {
                    return None;
                }
                domains.iter().copied().find(|domain| {
                    let got = canonical_intercept_domain(domain);
                    match self.kind.as_str() {
                        "domain_suffix" => {
                            got == want
                                || got
                                    .strip_suffix(&want)
                                    .is_some_and(|prefix| prefix.ends_with('.'))
                        }
                        "fuzzy_domain" => got.contains(&want),
                        _ => got == want,
                    }
                })
            }
            "exact_ip" => {
                let want = parse_intercept_ip(pattern)?;
                ips.iter()
                    .copied()
                    .find(|ip| parse_intercept_ip(ip) == Some(want))
            }
            "fuzzy_ip" => {
                let want =
                    canonical_intercept_ip(pattern).unwrap_or_else(|| pattern.to_lowercase());
                ips.iter().copied().find(|ip| {
                    ip.trim().to_lowercase().contains(&want)
                        || canonical_intercept_ip(ip).is_some_and(|c| c.contains(&want))
                })
            }
            "exact_url" => urls.iter().copied().find(|url| url.trim() == pattern),
            "fuzzy_url" => {
                let want = pattern.to_lowercase();
                urls.iter()
                    .copied()
                    .find(|url| url.to_lowercase().contains(&want))
            }
            "cidr" => {
                let net = Network::parse(pattern)?;
                ips.iter()
                    .copied()
                    .find(|ip| parse_intercept_ip(ip).is_some_and(|ip| net.contains(ip)))
            }
            _ => None,
        }
    }
}

/// Match ordered rules against candidates. IDNA-equivalent spellings are not
/// handled; do not use this interim matcher as an enforcement gate for IDNs.
pub fn match_asset_intercept_rules<'r, 'c>(
    rules: &'r [AssetInterceptRule],
    domains: &[&'c str],
    ips: &[&'c str],
    urls: &[&'c str],
) -> Option<(&'r AssetInterceptRule, &'c str)> {
    rules
        .iter()
        .filter(|rule| rule.enabled)
        .find_map(|rule| rule.matched(domains, ips, urls).map(|value| (rule, value)))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetGateDecision {
    pub allowed: bool,
    pub reason: String,
}

/// Apply ordered block rules before the allowlist. See the IDNA limitation on
/// [`match_asset_intercept_rules`] before integrating with an enforcement path.
pub fn evaluate_asset_gate(
    block: &[AssetInterceptRule],
    allow: &[AssetInterceptRule],
    domains: &[&str],
    ips: &[&str],
    urls: &[&str],
) -> AssetGateDecision {
    let reason = if let Some((rule, _)) = match_asset_intercept_rules(block, domains, ips, urls) {
        rule.reason()
    } else if allow.iter().any(|rule| rule.enabled)
        && match_asset_intercept_rules(allow, domains, ips, urls).is_none()
    {
        "Not in the task's allowed (whitelist) scope; testing is not permitted".into()
    } else {
        String::new()
    };
    AssetGateDecision {
        allowed: reason.is_empty(),
        reason,
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AssetInterceptHit {
    pub asset: Asset,
    pub reason: String,
}

impl Asset {
    pub fn intercept_label(&self) -> String {
        let target = [&self.domain, &self.url, &self.ip]
            .into_iter()
            .find(|s| !s.is_empty())
            .map_or_else(|| format!("#{}", self.id), Clone::clone);
        format!("Asset #{}[{}] {target}", self.id, self.typ)
    }
}

impl AssetInterceptHit {
    pub fn describe(&self) -> String {
        format!("{}: {}", self.asset.intercept_label(), self.reason)
    }
}

/// Keep hostnames and zone-qualified addresses out of persisted IP columns.
pub fn validate_asset_ip(value: &str) -> Result<(), String> {
    if value.is_empty() || value.parse::<IpAddr>().is_ok() {
        Ok(())
    } else {
        Err(format!("invalid asset ip: ip must be an IPv4/IPv6 address, got {value:?}. If this is a hostname, use type=subdomain and fill the domain field instead; if you really need to register the address, resolve its A/AAAA records first, then fill ip with the resolved address"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_dsl_rejects_deep_nesting_and_oversize() {
        for depth in [32, 33] {
            let text = format!("{}a{}", "(".repeat(depth), ")".repeat(depth));
            assert_eq!(parse_dsl(&text).is_ok(), depth == 32);
        }
        assert!(parse_dsl(&"a".repeat(4097)).is_err());
    }

    #[test]
    fn dsl_preserves_scope_outside_disjunction() {
        let node = parse_dsl(r#"Domain=="a b" or port>8080 AND title!=oops"#).unwrap();
        let (sql, args) = build_dsl_where(node.as_ref(), 1, true).unwrap();
        assert_eq!(sql, "((domain = $2) OR ((port > $3) AND ((page_title IS NULL OR page_title NOT ILIKE $4))))");
        assert_eq!(
            args,
            [
                DslArg::Text("a b".into()),
                DslArg::Integer(8080),
                DslArg::Text("%oops%".into())
            ]
        );
        assert!(validate_dsl("port=oops").is_err());
        assert!(validate_dsl("domain>oops").is_err());
    }

    #[test]
    fn suffix_matches_on_label_boundary_and_block_precedes_allow() {
        let rule = AssetInterceptRule {
            enabled: true,
            kind: "domain_suffix".into(),
            pattern: "*.Example.COM.".into(),
            ..Default::default()
        };
        let rules = [rule];
        assert!(match_asset_intercept_rules(&rules, &["a.EXAMPLE.com."], &[], &[]).is_some());
        assert!(match_asset_intercept_rules(
            &rules,
            &["badexample.com", "example.com.evil.net"],
            &[],
            &[]
        )
        .is_none());
        assert!(!evaluate_asset_gate(&rules, &rules, &["example.com"], &[], &[]).allowed);
    }

    #[test]
    fn canonical_ips_match_equivalent_spellings() {
        assert_eq!(
            canonical_intercept_ip(" ::ffff:192.0.2.1 ").unwrap(),
            "192.0.2.1"
        );
        assert_eq!(canonical_intercept_ip("fe80::1%eth0").unwrap(), "fe80::1");
        let rule = AssetInterceptRule {
            enabled: true,
            kind: "cidr".into(),
            pattern: "2001:db8::/32".into(),
            ..Default::default()
        };
        assert!(match_asset_intercept_rules(&[rule], &[], &["2001:0db8::1"], &[]).is_some());
    }
}
