//! Deterministic request-shape recovery from JS/TS bundles.
//!
//! [`crate::extract_js_ast_endpoints`] finds *which* routes a bundle calls. This module finds *what
//! is sent*: query parameters, JSON body fields, multipart fields, constants, and MD5-hashed
//! passwords. It abstractly evaluates the arguments of HTTP helper calls, then substitutes the
//! arguments of every caller (same bundle or, by export name, another bundle) into the wrapper
//! function that performs the call.

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, ArrayExpressionElement, ArrowFunctionExpression, AssignmentExpression,
    AssignmentOperator, AssignmentTarget, BinaryOperator, BindingPattern, BindingPatternKind,
    CallExpression, ChainElement, ConditionalExpression, ExportNamedDeclaration, Expression,
    FormalParameters, Function, FunctionBody, IfStatement, LogicalExpression, ModuleExportName,
    NewExpression, ObjectPropertyKind, Program, PropertyKey, ReturnStatement, Statement,
    UnaryOperator, VariableDeclarator,
};
use oxc_ast_visit::{Visit, walk};
use oxc_parser::Parser;
use oxc_span::SourceType;
use oxc_syntax::scope::ScopeFlags;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// Nesting limit for abstract evaluation and caller substitution.
const MAX_DEPTH: usize = 16;
/// Upper bound on caller substitutions, so call-heavy bundles stay linear.
const MAX_INSTANCES: usize = 20_000;

/// Statically inferred type of a request field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldType {
    Unknown,
    String,
    Integer,
    Number,
    Boolean,
    Array,
    Object,
    /// Lowercase hex MD5 of a caller-supplied value.
    Md5,
}

/// One request field. Body fields are named by RFC 6901 JSON pointer (`/data/date`); the empty
/// pointer means the caller supplies the whole document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldShape {
    pub name: String,
    pub ty: FieldType,
    pub required: bool,
    /// Literal the bundle always sends.
    pub constant: Option<Value>,
}

/// Merged request shape of one `(method, path)` pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestShape {
    pub method: String,
    /// Path or absolute URL with `{name}` placeholders and no query string.
    pub path: String,
    /// Exported name of the wrapper function, when the bundle keeps one.
    pub operation: Option<String>,
    pub query: Vec<FieldShape>,
    pub body: Vec<FieldShape>,
    /// The bundle passes a JSON body, possibly an empty object.
    pub sends_json: bool,
    pub multipart: bool,
}

type FnId = usize;

#[derive(Debug, Clone, PartialEq)]
struct Field {
    name: String,
    val: Val,
    optional: bool,
}

#[derive(Debug, Clone, PartialEq)]
enum Val {
    Unknown,
    Lit(Value),
    Typed(FieldType),
    Param(FnId, usize),
    Md5(Box<Val>),
    /// Value present only on some code paths.
    Opt(Box<Val>),
    Obj { fields: Vec<Field>, open: bool },
    Search { fields: Vec<Field>, open: bool },
    Form { fields: Vec<Field>, open: bool },
    /// String built from pieces; dynamic pieces carry a placeholder name.
    Tpl(Vec<Part>),
    Func(FnId),
    Module,
    /// Member of an imported module, resolved by export name when all bundles are loaded.
    Ext(String),
}

#[derive(Debug, Clone, PartialEq)]
enum Part {
    Text(String),
    Dyn(String, Val),
}

#[derive(Debug, Clone, Default)]
struct FnInfo {
    ret: Option<Val>,
    is_md5: bool,
}

#[derive(Debug, Clone)]
struct RawEndpoint {
    owner: Option<FnId>,
    method: String,
    url: Val,
    body: Option<Val>,
    multipart: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Callee {
    Local(FnId),
    External(String),
}

/// Accumulates request evidence across every bundle of one site.
#[derive(Debug, Default)]
pub struct ShapeCollector {
    functions: Vec<FnInfo>,
    endpoints: Vec<RawEndpoint>,
    calls: Vec<(Callee, Vec<Val>)>,
    exports: BTreeMap<String, Val>,
}

impl ShapeCollector {
    /// Records wrappers, HTTP calls, and call sites from an already-parsed `oxc` `Program`.
    pub(crate) fn add_program(&mut self, source: &str, program: &oxc_ast::ast::Program<'_>) {
        let mut walker = Walker {
            out: self,
            source,
            scopes: vec![Scope::default()],
            cond_depth: 0,
        };
        walker.visit_program(program);
        walker.close_scope();
    }

    /// Parses one bundle and records its wrappers, HTTP calls, and call sites. Unparseable input is
    /// ignored; route discovery reports it separately.
    pub fn add_source(&mut self, source: &str, filename: &str) {
        let base = SourceType::from_path(filename).unwrap_or_else(|_| SourceType::tsx());
        for module in [true, false] {
            let allocator = Allocator::default();
            let parsed = Parser::new(&allocator, source, base.with_module(module)).parse();
            if parsed.panicked {
                continue;
            }
            self.add_program(source, &parsed.program);
            return;
        }
    }

    /// Links callers to wrappers and returns shapes sorted by method and path.
    pub fn finish(self) -> Vec<RequestShape> {
        let mut by_callee: BTreeMap<&Callee, Vec<&Vec<Val>>> = BTreeMap::new();
        for (callee, args) in &self.calls {
            by_callee.entry(callee).or_default().push(args);
        }
        let mut names: BTreeMap<FnId, &str> = BTreeMap::new();
        for (name, val) in &self.exports {
            if let Val::Func(id) = val
                && name != "default"
            {
                names.entry(*id).or_insert(name);
            }
        }

        let mut merged: BTreeMap<(String, String), RequestShape> = BTreeMap::new();
        let mut instances = 0usize;
        for ep in &self.endpoints {
            // The flag marks an ancestor that already gave a shape, making its callers examples.
            let mut frontier = vec![(ep.owner, ep.url.clone(), ep.body.clone(), 0usize, false)];
            while let Some((owner, url, body, depth, refines)) = frontier.pop() {
                let operation = ep.owner.and_then(|id| names.get(&id)).map(|s| (*s).to_string());
                let mut shaped = refines;
                if let Some(shape) = self.shape(ep, &url, body.as_ref(), !refines, operation) {
                    shaped = true;
                    let key = (shape.method.clone(), structural_key(&shape.path));
                    match merged.get_mut(&key) {
                        Some(existing) => merge_shape(existing, shape, !refines),
                        None => {
                            merged.insert(key, shape);
                        }
                    }
                }
                let Some(owner) = owner else { continue };
                if depth >= 3 || !(mentions(&url, owner) || body.as_ref().is_some_and(|b| mentions(b, owner))) {
                    continue;
                }
                let mut callees = vec![Callee::Local(owner)];
                if let Some(name) = names.get(&owner) {
                    callees.push(Callee::External((*name).to_string()));
                }
                for callee in &callees {
                    for args in by_callee.get(callee).into_iter().flatten() {
                        instances += 1;
                        if instances > MAX_INSTANCES {
                            break;
                        }
                        let next_owner = args.iter().find_map(param_owner);
                        frontier.push((
                            next_owner,
                            substitute(&url, owner, args, 0),
                            body.as_ref().map(|b| substitute(b, owner, args, 0)),
                            depth + 1,
                            shaped,
                        ));
                    }
                }
            }
        }
        merged.into_values().collect()
    }

    fn shape(
        &self,
        ep: &RawEndpoint,
        url: &Val,
        body: Option<&Val>,
        is_base: bool,
        operation: Option<String>,
    ) -> Option<RequestShape> {
        let mut parts = Vec::new();
        self.flatten_url(url, &mut parts, 0);
        let (path, mut query) = self.split_url(&parts)?;
        let mut body_fields = Vec::new();
        let mut multipart = ep.multipart;
        let mut sends_json = false;
        if let Some(body) = body {
            match self.resolve(body, 0) {
                Val::Form { fields, open } => {
                    multipart = true;
                    for f in fields {
                        push_field(&mut body_fields, self.field(&format!("/{}", escape_pointer(&f.name)), &f.val, !f.optional));
                    }
                    if open && body_fields.is_empty() {
                        push_field(&mut body_fields, unknown_field("/file", false));
                    }
                }
                other if multipart => {
                    let _ = other;
                    push_field(&mut body_fields, unknown_field("/file", false));
                }
                other => {
                    sends_json = true;
                    self.body_fields("", &other, true, &mut body_fields, 0);
                }
            }
        }
        if !is_base {
            // A literal at one call site is an example, not a constant of the endpoint.
            for f in body_fields.iter_mut().chain(query.iter_mut()) {
                f.constant = None;
            }
        }
        Some(RequestShape {
            method: ep.method.clone(),
            path,
            operation,
            query,
            body: body_fields,
            sends_json,
            multipart,
        })
    }

    fn body_fields(&self, prefix: &str, val: &Val, required: bool, out: &mut Vec<FieldShape>, depth: usize) {
        match val {
            Val::Opt(inner) => {
                let inner = self.resolve(inner, depth);
                self.body_fields(prefix, &inner, false, out, depth + 1);
            }
            Val::Obj { fields, open } if depth < MAX_DEPTH && !(fields.is_empty() && !open && !prefix.is_empty()) => {
                if *open {
                    push_field(
                        out,
                        FieldShape {
                            name: prefix.to_string(),
                            ty: FieldType::Object,
                            required: required && fields.is_empty(),
                            constant: None,
                        },
                    );
                }
                for f in fields {
                    let name = format!("{prefix}/{}", escape_pointer(&f.name));
                    let resolved = self.resolve(&f.val, depth);
                    self.body_fields(&name, &resolved, required && !f.optional, out, depth + 1);
                }
            }
            Val::Lit(Value::Null) if prefix.is_empty() => {}
            _ if prefix.is_empty() => push_field(
                out,
                FieldShape {
                    name: String::new(),
                    ty: FieldType::Object,
                    required,
                    constant: None,
                },
            ),
            _ => push_field(out, self.field(prefix, val, required)),
        }
    }

    fn field(&self, name: &str, val: &Val, required: bool) -> FieldShape {
        let (val, required) = match val {
            Val::Opt(inner) => (self.resolve(inner, 0), false),
            other => (self.resolve(other, 0), required),
        };
        FieldShape {
            name: name.to_string(),
            ty: value_type(&val),
            required,
            constant: match &val {
                // `undefined` and `null` placeholders carry no information.
                Val::Lit(v) if !v.is_null() => Some(v.clone()),
                Val::Obj { fields, open: false } if fields.is_empty() => Some(json!({})),
                _ => None,
            },
        }
    }

    /// Follows export references to their definition.
    fn resolve(&self, val: &Val, depth: usize) -> Val {
        match val {
            Val::Ext(name) if depth < MAX_DEPTH => match self.exports.get(name) {
                Some(v) if v != val => self.resolve(v, depth + 1),
                _ => Val::Unknown,
            },
            other => other.clone(),
        }
    }

    fn flatten_url(&self, val: &Val, out: &mut Vec<(Part, bool)>, depth: usize) {
        self.flatten_url_opt(val, "param", false, out, depth);
    }

    fn flatten_url_opt(&self, val: &Val, name: &str, optional: bool, out: &mut Vec<(Part, bool)>, depth: usize) {
        if depth > MAX_DEPTH {
            return;
        }
        match self.resolve(val, depth) {
            Val::Lit(Value::String(s)) => out.push((Part::Text(s), optional)),
            Val::Lit(Value::Null) => {}
            Val::Lit(other) => out.push((Part::Text(other.to_string()), optional)),
            Val::Opt(inner) => self.flatten_url_opt(&inner, name, true, out, depth + 1),
            Val::Tpl(parts) => {
                for part in parts {
                    match part {
                        Part::Text(t) => out.push((Part::Text(t), optional)),
                        Part::Dyn(n, v) => self.flatten_url_opt(&v, &n, optional, out, depth + 1),
                    }
                }
            }
            other => out.push((Part::Dyn(name.to_string(), other), optional)),
        }
    }

    /// Splits flattened URL parts into a path template and query fields.
    fn split_url(&self, parts: &[(Part, bool)]) -> Option<(String, Vec<FieldShape>)> {
        let mut path = String::new();
        let mut query: Vec<FieldShape> = Vec::new();
        let mut in_query = false;
        let mut done = false;
        // Pending `key=` awaiting its value, and literal text accumulated for the current pair.
        let mut pair = String::new();
        let mut pair_optional = false;
        for (part, optional) in parts {
            if done {
                break;
            }
            match part {
                Part::Text(text) => {
                    let mut rest = text.as_str();
                    if let Some((before, _)) = rest.split_once('#') {
                        rest = before;
                        done = true;
                    }
                    if in_query {
                        // `url.includes("?") ? "&" : "?"` evaluates to `?` even after a query.
                        if let Some(more) = rest.strip_prefix('?') {
                            flush_pair(&mut query, &mut pair, pair_optional);
                            rest = more;
                        }
                    } else {
                        match rest.split_once('?') {
                            Some((p, q)) => {
                                path.push_str(p);
                                in_query = true;
                                rest = q;
                            }
                            None => {
                                path.push_str(rest);
                                continue;
                            }
                        }
                    }
                    let mut pieces = rest.split('&').peekable();
                    while let Some(piece) = pieces.next() {
                        if pair.is_empty() {
                            pair_optional = *optional;
                        }
                        pair.push_str(piece);
                        if pieces.peek().is_some() {
                            flush_pair(&mut query, &mut pair, pair_optional);
                        }
                    }
                }
                Part::Dyn(name, val) if !in_query => {
                    if let Val::Search { .. } = val {
                        continue;
                    }
                    path.push('{');
                    path.push_str(name);
                    path.push('}');
                }
                Part::Dyn(_, val) => match (pair.strip_suffix('='), val) {
                    (Some(key), _) if !key.is_empty() && !key.contains('=') => {
                        let field = self.field(&percent_decode(key), val, !pair_optional && !*optional);
                        push_field(&mut query, field);
                        pair.clear();
                    }
                    (_, Val::Search { fields, open }) => {
                        for f in fields {
                            let mut field = self.field(&f.name, &f.val, !f.optional && !*optional);
                            // An array handed to URLSearchParams is joined with commas.
                            if let Val::Lit(Value::Array(items)) = &f.val {
                                field.ty = FieldType::String;
                                field.constant = Some(Value::String(join_literals(items)));
                            }
                            push_field(&mut query, field);
                        }
                        if *open {
                            push_field(&mut query, unknown_field("", false));
                        }
                        pair.clear();
                    }
                    (None, _) if pair.is_empty() => push_field(&mut query, unknown_field("", false)),
                    // Dynamic text inside a value (`ids=a,${b}`): keep the key, drop the literal.
                    _ => {
                        let key = pair.split('=').next().unwrap_or_default().to_string();
                        if !key.is_empty() {
                            push_field(&mut query, unknown_field(&percent_decode(&key), !pair_optional));
                        }
                        pair.clear();
                    }
                },
            }
        }
        flush_pair(&mut query, &mut pair, pair_optional);
        let looks_like_url = path.starts_with("https://")
            || path.starts_with("http://")
            || (path.starts_with('/') && !path.starts_with("//"));
        (looks_like_url && path.len() > 1).then_some((path, query))
    }
}

fn flush_pair(query: &mut Vec<FieldShape>, pair: &mut String, optional: bool) {
    if let Some((key, value)) = pair.split_once('=')
        && !key.is_empty()
    {
        push_field(
            query,
            FieldShape {
                name: percent_decode(key),
                ty: FieldType::String,
                required: !optional,
                constant: Some(Value::String(percent_decode(value))),
            },
        );
    }
    pair.clear();
}

fn unknown_field(name: &str, required: bool) -> FieldShape {
    FieldShape {
        name: name.to_string(),
        ty: FieldType::Unknown,
        required,
        constant: None,
    }
}

fn push_field(out: &mut Vec<FieldShape>, field: FieldShape) {
    match out.iter_mut().find(|f| f.name == field.name) {
        Some(existing) => {
            existing.required |= field.required;
            existing.ty = join_types(existing.ty, field.ty);
            if existing.constant != field.constant {
                existing.constant = None;
            }
        }
        None => out.push(field),
    }
}

/// Joins two observations of one operation. `is_base` marks a second wrapper for the same route;
/// otherwise `next` is a caller instance and may only refine types and add optional fields.
fn merge_shape(into: &mut RequestShape, next: RequestShape, is_base: bool) {
    into.operation = into.operation.take().or(next.operation);
    into.sends_json |= next.sends_json;
    into.multipart |= next.multipart;
    if into.path.matches('{').count() == next.path.matches('{').count()
        && placeholder_score(&next.path) > placeholder_score(&into.path)
    {
        into.path = next.path;
    }
    merge_fields(&mut into.query, next.query, is_base);
    merge_fields(&mut into.body, next.body, is_base);
}

fn merge_fields(into: &mut Vec<FieldShape>, next: Vec<FieldShape>, is_base: bool) {
    if is_base {
        for f in into.iter_mut() {
            if !next.iter().any(|n| n.name == f.name) {
                f.required = false;
            }
        }
    }
    for mut field in next {
        match into.iter_mut().find(|f| f.name == field.name) {
            Some(existing) => {
                existing.ty = join_types(existing.ty, field.ty);
                if is_base {
                    existing.required &= field.required;
                    if existing.constant != field.constant {
                        existing.constant = None;
                    }
                }
            }
            None => {
                field.required = false;
                if is_base {
                    // Sent by one wrapper only: a default would leak into the other's requests.
                    field.constant = None;
                }
                into.push(field);
            }
        }
    }
}

fn join_types(a: FieldType, b: FieldType) -> FieldType {
    use FieldType::{Integer, Number, Unknown};
    match (a, b) {
        (x, y) if x == y => x,
        (Unknown, x) | (x, Unknown) => x,
        (Integer, Number) | (Number, Integer) => Number,
        _ => Unknown,
    }
}

fn placeholder_score(path: &str) -> usize {
    path.split('/')
        .filter_map(|s| s.strip_prefix('{').and_then(|s| s.strip_suffix('}')))
        .map(|n| if n == "param" { 0 } else { n.len().min(20) })
        .sum()
}

/// Path with every placeholder blanked, so differently named parameters compare equal.
pub fn structural_key(path: &str) -> String {
    path.split('/')
        .map(|s| if s.starts_with('{') && s.ends_with('}') { "{}" } else { s })
        .collect::<Vec<_>>()
        .join("/")
}

fn escape_pointer(name: &str) -> String {
    name.replace('~', "~0").replace('/', "~1")
}

fn percent_decode(raw: &str) -> String {
    url::form_urlencoded::parse(format!("k={raw}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

fn join_literals(items: &[Value]) -> String {
    items
        .iter()
        .map(|v| v.as_str().map_or_else(|| v.to_string(), ToString::to_string))
        .collect::<Vec<_>>()
        .join(",")
}

fn value_type(val: &Val) -> FieldType {
    match val {
        Val::Lit(Value::String(_)) | Val::Tpl(_) => FieldType::String,
        Val::Lit(Value::Bool(_)) => FieldType::Boolean,
        Val::Lit(Value::Number(n)) if n.is_f64() => FieldType::Number,
        Val::Lit(Value::Number(_)) => FieldType::Integer,
        Val::Lit(Value::Array(_)) => FieldType::Array,
        Val::Lit(Value::Object(_)) | Val::Obj { .. } => FieldType::Object,
        Val::Typed(t) => *t,
        Val::Md5(_) => FieldType::Md5,
        Val::Opt(inner) => value_type(inner),
        _ => FieldType::Unknown,
    }
}

fn param_owner(val: &Val) -> Option<FnId> {
    match val {
        Val::Param(id, _) => Some(*id),
        Val::Md5(v) | Val::Opt(v) => param_owner(v),
        Val::Obj { fields, .. } | Val::Search { fields, .. } | Val::Form { fields, .. } => {
            fields.iter().find_map(|f| param_owner(&f.val))
        }
        Val::Tpl(parts) => parts.iter().find_map(|p| match p {
            Part::Dyn(_, v) => param_owner(v),
            Part::Text(_) => None,
        }),
        _ => None,
    }
}

fn mentions(val: &Val, id: FnId) -> bool {
    match val {
        Val::Param(owner, _) => *owner == id,
        Val::Md5(v) | Val::Opt(v) => mentions(v, id),
        Val::Obj { fields, .. } | Val::Search { fields, .. } | Val::Form { fields, .. } => {
            fields.iter().any(|f| mentions(&f.val, id))
        }
        Val::Tpl(parts) => parts.iter().any(|p| matches!(p, Part::Dyn(_, v) if mentions(v, id))),
        _ => false,
    }
}

fn substitute(val: &Val, id: FnId, args: &[Val], depth: usize) -> Val {
    if depth > MAX_DEPTH {
        return Val::Unknown;
    }
    let subst_fields = |fields: &[Field]| -> Vec<Field> {
        fields
            .iter()
            .map(|f| Field {
                name: f.name.clone(),
                val: substitute(&f.val, id, args, depth + 1),
                optional: f.optional,
            })
            .collect()
    };
    match val {
        Val::Param(owner, idx) if *owner == id => args.get(*idx).cloned().unwrap_or(Val::Lit(Value::Null)),
        Val::Md5(v) => Val::Md5(Box::new(substitute(v, id, args, depth + 1))),
        Val::Opt(v) => Val::Opt(Box::new(substitute(v, id, args, depth + 1))),
        Val::Obj { fields, open } => Val::Obj { fields: subst_fields(fields), open: *open },
        Val::Search { fields, open } => Val::Search { fields: subst_fields(fields), open: *open },
        Val::Form { fields, open } => Val::Form { fields: subst_fields(fields), open: *open },
        Val::Tpl(parts) => Val::Tpl(
            parts
                .iter()
                .enumerate()
                .map(|(i, p)| match p {
                    // A literal argument in the path is one caller's value, not a fixed segment,
                    // unless it is the URL a wrapper extends.
                    Part::Dyn(n, v) => match substitute(v, id, args, depth + 1) {
                        url @ Val::Lit(_) if i == 0 && is_url_literal(&url) => Part::Dyn(n.clone(), url),
                        lit @ Val::Lit(_) => Part::Dyn(n.clone(), typed(&lit)),
                        other => Part::Dyn(n.clone(), other),
                    },
                    text => text.clone(),
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

#[derive(Debug, Clone)]
struct Binding {
    val: Val,
    cond_depth: usize,
}

#[derive(Debug, Default)]
struct Scope {
    vars: BTreeMap<String, Binding>,
    function: Option<FnId>,
    /// `(exported name, local name)` pairs resolved when the scope closes.
    pending_exports: Vec<(String, String)>,
}

struct Walker<'s, 'c> {
    out: &'c mut ShapeCollector,
    source: &'s str,
    scopes: Vec<Scope>,
    /// Enclosing conditionals within the current function.
    cond_depth: usize,
}

impl Walker<'_, '_> {
    fn lookup(&self, name: &str) -> Option<&Val> {
        self.scopes.iter().rev().find_map(|s| s.vars.get(name)).map(|b| &b.val)
    }

    fn bind(&mut self, name: &str, val: Val) {
        let cond_depth = self.cond_depth;
        if let Some(scope) = self.scopes.last_mut() {
            scope.vars.insert(name.to_string(), Binding { val, cond_depth });
        }
    }

    /// Mutable binding plus whether the mutation happens on a conditional path.
    fn lookup_mut(&mut self, name: &str) -> Option<(&mut Val, bool)> {
        let current = self.scopes.len().checked_sub(1)?;
        let idx = self.scopes.iter().rposition(|s| s.vars.contains_key(name))?;
        let cond_depth = self.cond_depth;
        let binding = self.scopes.get_mut(idx)?.vars.get_mut(name)?;
        // A mutation from a nested callback (`xs.forEach(x => q.append(..))`) may not run.
        let conditional = idx != current || cond_depth > binding.cond_depth;
        Some((&mut binding.val, conditional))
    }

    fn close_scope(&mut self) {
        let Some(scope) = self.scopes.last() else { return };
        let resolved: Vec<(String, Val)> = scope
            .pending_exports
            .iter()
            .filter_map(|(name, local)| self.lookup(local).map(|v| (name.clone(), v.clone())))
            .collect();
        for (name, val) in resolved {
            self.out.exports.entry(name).or_insert(val);
        }
        self.scopes.pop();
    }

    fn new_function(&mut self, span: oxc_span::Span) -> FnId {
        let len = span.end.saturating_sub(span.start) as usize;
        let is_md5 = if len < 400 {
            let body_source = self.slice(span);
            (body_source.contains("\"md5\"") || body_source.contains("'md5'"))
                && body_source.contains("digest")
        } else {
            false
        };
        self.out.functions.push(FnInfo { ret: None, is_md5 });
        self.out.functions.len() - 1
    }

    fn slice(&self, span: oxc_span::Span) -> &str {
        self.source.get(span.start as usize..span.end as usize).unwrap_or_default()
    }

    /// Binds hoisted function declarations before the statements that use them.
    fn hoist(&mut self, stmts: &[Statement<'_>]) {
        for stmt in stmts {
            let func = match stmt {
                Statement::FunctionDeclaration(f) => f,
                Statement::ExportNamedDeclaration(e) => match &e.declaration {
                    Some(oxc_ast::ast::Declaration::FunctionDeclaration(f)) => f,
                    _ => continue,
                },
                _ => continue,
            };
            if let Some(id) = &func.id {
                let fid = self.new_function(func.span);
                self.bind(id.name.as_str(), Val::Func(fid));
            }
        }
    }

    fn enter_function(&mut self, id: FnId, params: &FormalParameters<'_>) -> usize {
        self.scopes.push(Scope {
            function: Some(id),
            ..Scope::default()
        });
        let saved = std::mem::take(&mut self.cond_depth);
        for (idx, param) in params.items.iter().enumerate() {
            match &param.pattern.kind {
                BindingPatternKind::AssignmentPattern(a) => {
                    let default = self.eval(&a.right, 0);
                    // A defaulted parameter is optional at the call site.
                    let val = match value_type(&default) {
                        FieldType::Unknown => match default {
                            Val::Ext(_) | Val::Search { .. } => Val::Opt(Box::new(default)),
                            _ => Val::Opt(Box::new(Val::Param(id, idx))),
                        },
                        FieldType::Object | FieldType::Array => Val::Opt(Box::new(Val::Param(id, idx))),
                        t => Val::Opt(Box::new(Val::Typed(t))),
                    };
                    self.bind_pattern(&a.left, val);
                }
                _ => self.bind_pattern(&param.pattern, Val::Param(id, idx)),
            }
        }
        saved
    }

    fn leave_function(&mut self, saved: usize) {
        self.cond_depth = saved;
        self.close_scope();
    }

    fn bind_pattern(&mut self, pattern: &BindingPattern<'_>, val: Val) {
        match &pattern.kind {
            BindingPatternKind::BindingIdentifier(id) => self.bind(id.name.as_str(), val),
            BindingPatternKind::ObjectPattern(obj) => {
                for prop in &obj.properties {
                    self.bind_pattern(&prop.value, Val::Unknown);
                }
            }
            BindingPatternKind::ArrayPattern(arr) => {
                for item in arr.elements.iter().flatten() {
                    self.bind_pattern(item, Val::Unknown);
                }
            }
            BindingPatternKind::AssignmentPattern(a) => self.bind_pattern(&a.left, Val::Unknown),
        }
    }

    fn current_function(&self) -> Option<FnId> {
        self.scopes.iter().rev().find_map(|s| s.function)
    }

    fn record_return(&mut self, val: Val) {
        if let Some(id) = self.current_function()
            && let Some(info) = self.out.functions.get_mut(id)
        {
            info.ret = Some(match info.ret.take() {
                Some(prev) => choose(prev, val),
                None => val,
            });
        }
    }

    fn eval(&self, expr: &Expression<'_>, depth: usize) -> Val {
        if depth > MAX_DEPTH {
            return Val::Unknown;
        }
        let next = depth + 1;
        match expr {
            Expression::StringLiteral(s) => Val::Lit(json!(s.value.as_str())),
            Expression::BooleanLiteral(b) => Val::Lit(json!(b.value)),
            Expression::NullLiteral(_) => Val::Lit(Value::Null),
            Expression::NumericLiteral(n) => {
                if n.value.fract() == 0.0 && n.value.abs() < 9_007_199_254_740_992.0 {
                    Val::Lit(json!(n.value as i64))
                } else {
                    Val::Lit(json!(n.value))
                }
            }
            Expression::Identifier(id) if id.name == "undefined" => Val::Lit(Value::Null),
            Expression::Identifier(id) => self.lookup(id.name.as_str()).cloned().unwrap_or(Val::Unknown),
            Expression::TemplateLiteral(t) => {
                let mut parts = Vec::new();
                for (i, quasi) in t.quasis.iter().enumerate() {
                    let text = quasi.value.cooked.as_ref().unwrap_or(&quasi.value.raw).as_str();
                    if !text.is_empty() {
                        parts.push(Part::Text(text.to_string()));
                    }
                    if let Some(e) = t.expressions.get(i) {
                        parts.push(Part::Dyn(placeholder_name(e), self.eval(e, next)));
                    }
                }
                simplify_template(parts)
            }
            Expression::ParenthesizedExpression(p) => self.eval(&p.expression, next),
            Expression::TSAsExpression(t) => self.eval(&t.expression, next),
            Expression::TSSatisfiesExpression(t) => self.eval(&t.expression, next),
            Expression::TSNonNullExpression(t) => self.eval(&t.expression, next),
            Expression::AwaitExpression(a) => self.eval(&a.argument, next),
            Expression::SequenceExpression(s) => {
                s.expressions.last().map_or(Val::Unknown, |e| self.eval(e, next))
            }
            Expression::ConditionalExpression(c) => {
                choose(self.eval(&c.consequent, next), self.eval(&c.alternate, next))
            }
            Expression::LogicalExpression(l) => {
                let right = self.eval(&l.right, next);
                if l.operator == oxc_syntax::operator::LogicalOperator::And {
                    // `cond && value`
                    return optional(right);
                }
                let left = self.eval(&l.left, next);
                match (&left, &right) {
                    (Val::Unknown, _) => typed(&right),
                    (Val::Param(..) | Val::Opt(_), _) => optional(left),
                    _ => left,
                }
            }
            Expression::UnaryExpression(u) => match u.operator {
                UnaryOperator::UnaryPlus | UnaryOperator::UnaryNegation => {
                    match self.eval(&u.argument, next) {
                        Val::Lit(Value::Number(n)) if u.operator == UnaryOperator::UnaryNegation => n
                            .as_i64()
                            .map(|i| Val::Lit(json!(-i)))
                            .or_else(|| n.as_f64().map(|f| Val::Lit(json!(-f))))
                            .unwrap_or(Val::Typed(FieldType::Number)),
                        v if value_type(&v) == FieldType::Boolean => Val::Typed(FieldType::Integer),
                        _ => Val::Typed(FieldType::Number),
                    }
                }
                UnaryOperator::LogicalNot => match &u.argument {
                    Expression::NumericLiteral(n) => Val::Lit(json!(n.value == 0.0)),
                    _ => Val::Typed(FieldType::Boolean),
                },
                UnaryOperator::Void => Val::Lit(Value::Null),
                UnaryOperator::Typeof => Val::Typed(FieldType::String),
                _ => Val::Unknown,
            },
            Expression::BinaryExpression(b) => match b.operator {
                BinaryOperator::Addition => {
                    let left = self.eval(&b.left, next);
                    let right = self.eval(&b.right, next);
                    if is_stringy(&left) || is_stringy(&right) {
                        concat(left, placeholder_name(&b.left), right, placeholder_name(&b.right))
                    } else if value_type(&left) != FieldType::Unknown && value_type(&right) != FieldType::Unknown {
                        Val::Typed(FieldType::Number)
                    } else {
                        Val::Unknown
                    }
                }
                BinaryOperator::Subtraction
                | BinaryOperator::Multiplication
                | BinaryOperator::Division
                | BinaryOperator::Remainder
                | BinaryOperator::Exponential => Val::Typed(FieldType::Number),
                op if op.is_equality() || op.is_compare() => Val::Typed(FieldType::Boolean),
                _ => Val::Unknown,
            },
            Expression::ObjectExpression(o) => {
                let mut fields: Vec<Field> = Vec::new();
                let mut open = false;
                for prop in &o.properties {
                    match prop {
                        ObjectPropertyKind::ObjectProperty(p) => match property_key(&p.key) {
                            Some(name) if !p.computed => {
                                let val = self.eval(&p.value, next);
                                set_field(&mut fields, name, val, false);
                            }
                            _ => open = true,
                        },
                        ObjectPropertyKind::SpreadProperty(s) => {
                            let (val, conditional) = match self.eval(&s.argument, next) {
                                Val::Opt(v) => (*v, true),
                                v => (v, false),
                            };
                            match val {
                                Val::Obj { fields: inner, open: inner_open } => {
                                    open |= inner_open;
                                    for f in inner {
                                        set_field(&mut fields, f.name, f.val, f.optional || conditional);
                                    }
                                }
                                Val::Lit(Value::Null) => {}
                                _ => open = true,
                            }
                        }
                    }
                }
                Val::Obj { fields, open }
            }
            Expression::ArrayExpression(a) => {
                let mut items = Vec::new();
                for el in &a.elements {
                    match el {
                        ArrayExpressionElement::SpreadElement(_) | ArrayExpressionElement::Elision(_) => {
                            return Val::Typed(FieldType::Array);
                        }
                        other => match other.as_expression().map(|e| self.eval(e, next)) {
                            Some(Val::Lit(v)) => items.push(v),
                            _ => return Val::Typed(FieldType::Array),
                        },
                    }
                }
                Val::Lit(Value::Array(items))
            }
            Expression::StaticMemberExpression(m) => {
                self.eval_member(&m.object, m.property.name.as_str(), next)
            }
            Expression::ComputedMemberExpression(_) => Val::Unknown,
            Expression::ChainExpression(c) => match &c.expression {
                ChainElement::StaticMemberExpression(m) => {
                    self.eval_member(&m.object, m.property.name.as_str(), next)
                }
                ChainElement::CallExpression(call) => self.eval_call(call, next),
                _ => Val::Unknown,
            },
            Expression::NewExpression(n) => self.eval_new(n, next),
            Expression::CallExpression(c) => self.eval_call(c, next),
            _ => Val::Unknown,
        }
    }

    fn eval_member(&self, object: &Expression<'_>, name: &str, depth: usize) -> Val {
        match self.eval(object, depth) {
            Val::Module => Val::Ext(name.to_string()),
            Val::Obj { fields, .. } => fields
                .into_iter()
                .find(|f| f.name == name)
                .map_or(Val::Unknown, |f| if f.optional { optional(f.val) } else { f.val }),
            _ if name == "length" => Val::Typed(FieldType::Integer),
            _ => Val::Unknown,
        }
    }

    fn eval_new(&self, new: &NewExpression<'_>, depth: usize) -> Val {
        let Some(name) = callee_name(&new.callee) else {
            return Val::Unknown;
        };
        let arg = new
            .arguments
            .first()
            .and_then(Argument::as_expression)
            .map(|e| self.eval(e, depth));
        match name {
            "FormData" => Val::Form { fields: Vec::new(), open: arg.is_some() },
            "URLSearchParams" => match arg {
                None => Val::Search { fields: Vec::new(), open: false },
                Some(Val::Obj { fields, open }) => Val::Search { fields, open },
                Some(Val::Search { fields, open }) => Val::Search { fields, open },
                Some(_) => Val::Search { fields: Vec::new(), open: true },
            },
            _ => Val::Unknown,
        }
    }

    fn eval_call(&self, call: &CallExpression<'_>, depth: usize) -> Val {
        let arg = |idx: usize| {
            call.arguments
                .get(idx)
                .and_then(Argument::as_expression)
                .map_or(Val::Unknown, |e| self.eval(e, depth))
        };
        let callee = unwrap_callee(&call.callee);
        if let Expression::StaticMemberExpression(m) = callee {
            let name = m.property.name.as_str();
            let on_global = |global: &str| matches!(&m.object, Expression::Identifier(id) if id.name == global);
            if on_global("JSON") && name == "stringify" {
                return arg(0);
            }
            if on_global("Math") {
                return Val::Typed(if matches!(name, "floor" | "round" | "ceil" | "trunc") {
                    FieldType::Integer
                } else {
                    FieldType::Number
                });
            }
            if on_global("Date") && name == "now" {
                return Val::Typed(FieldType::Integer);
            }
            if on_global("Object") && name == "fromEntries" {
                return Val::Obj { fields: Vec::new(), open: true };
            }
            // Turbopack/webpack module import: `t.i(995160)` / `r(995160)`.
            if matches!(name, "i" | "r" | "n") && call.arguments.len() == 1 && matches!(arg(0), Val::Lit(Value::Number(_))) {
                return Val::Module;
            }
            match name {
                "toString" => {
                    return match self.eval(&m.object, depth) {
                        v @ (Val::Search { .. } | Val::Param(..) | Val::Opt(_)) => v,
                        _ => Val::Typed(FieldType::String),
                    };
                }
                "join" | "trim" | "toISOString" | "toLowerCase" | "toUpperCase" | "replace" | "toFixed"
                | "padStart" => return Val::Typed(FieldType::String),
                "getTime" | "valueOf" => return Val::Typed(FieldType::Integer),
                "map" | "filter" | "slice" | "concat" | "flatMap" => return Val::Typed(FieldType::Array),
                "digest" if self.slice(call.span).contains("md5") => {
                    return Val::Md5(Box::new(self.md5_input(&m.object, depth)));
                }
                _ => {}
            }
        }
        match self.eval(callee, depth) {
            Val::Func(id) => {
                let args: Vec<Val> = call
                    .arguments
                    .iter()
                    .map(|a| a.as_expression().map_or(Val::Unknown, |e| self.eval(e, depth)))
                    .collect();
                let info = self.out.functions.get(id);
                if info.is_some_and(|f| f.is_md5) {
                    return Val::Md5(Box::new(args.into_iter().next().unwrap_or(Val::Unknown)));
                }
                match info.and_then(|f| f.ret.as_ref()) {
                    Some(ret) if self.is_url(ret, &args, id) => substitute(ret, id, &args, 0),
                    // Unknown helper around a URL (`withToken("/api/x")`): keep the URL.
                    None => args.into_iter().next().filter(is_url_literal).unwrap_or(Val::Unknown),
                    Some(_) => Val::Unknown,
                }
            }
            _ => match callee_name(callee) {
                Some("encodeURIComponent" | "encodeURI") => arg(0),
                Some("String") => Val::Typed(FieldType::String),
                Some("Number" | "parseFloat") => Val::Typed(FieldType::Number),
                Some("parseInt") => Val::Typed(FieldType::Integer),
                Some("Boolean") => Val::Typed(FieldType::Boolean),
                Some("md5" | "MD5") => Val::Md5(Box::new(arg(0))),
                _ => Val::Unknown,
            },
        }
    }

    fn is_url(&self, ret: &Val, args: &[Val], id: FnId) -> bool {
        is_url_literal(&substitute(ret, id, args, 0))
    }

    /// `createHash("md5").update(x)` -> `x`
    fn md5_input(&self, expr: &Expression<'_>, depth: usize) -> Val {
        if let Expression::CallExpression(update) = expr
            && let Some(input) = update.arguments.first().and_then(Argument::as_expression)
        {
            return self.eval(input, depth);
        }
        Val::Unknown
    }

    /// `x.append("k", v)` / `x.set("k", v)` on a tracked `FormData` or `URLSearchParams`.
    fn track_append(&mut self, call: &CallExpression<'_>) -> bool {
        let Expression::StaticMemberExpression(m) = unwrap_callee(&call.callee) else {
            return false;
        };
        let Expression::Identifier(id) = &m.object else {
            return false;
        };
        if !matches!(m.property.name.as_str(), "append" | "set") || call.arguments.len() < 2 {
            return false;
        }
        let Some(Expression::StringLiteral(key)) = call.arguments.first().and_then(Argument::as_expression) else {
            return false;
        };
        let val = call
            .arguments
            .get(1)
            .and_then(Argument::as_expression)
            .map_or(Val::Unknown, |e| self.eval(e, 0));
        if let Some((target, conditional)) = self.lookup_mut(id.name.as_str())
            && let Val::Form { fields, .. } | Val::Search { fields, .. } = target
        {
            set_field(fields, key.value.to_string(), val, conditional);
            return true;
        }
        false
    }

    fn track_exports(&mut self, call: &CallExpression<'_>) {
        let Expression::StaticMemberExpression(m) = unwrap_callee(&call.callee) else {
            return;
        };
        // Turbopack: `t.s(["name", () => local, "other", 0, local], id)`
        if m.property.name == "s"
            && let Some(Expression::ArrayExpression(arr)) = call.arguments.first().and_then(Argument::as_expression)
        {
            let mut name: Option<String> = None;
            for el in &arr.elements {
                let Some(expr) = el.as_expression() else { continue };
                match expr {
                    Expression::StringLiteral(s) if name.is_none() => name = Some(s.value.to_string()),
                    Expression::NumericLiteral(_) if name.is_some() => {}
                    other => {
                        if let Some(exported) = name.take() {
                            self.export_expression(exported, other);
                        }
                    }
                }
            }
        }
        // webpack: `r.d(exports, { name: () => local })`
        if m.property.name == "d"
            && let Some(Expression::ObjectExpression(obj)) = call.arguments.get(1).and_then(Argument::as_expression)
        {
            for prop in &obj.properties {
                if let ObjectPropertyKind::ObjectProperty(p) = prop
                    && let Some(name) = property_key(&p.key)
                {
                    self.export_expression(name, &p.value);
                }
            }
        }
    }

    fn export_expression(&mut self, exported: String, expr: &Expression<'_>) {
        let local = match expr {
            Expression::Identifier(id) => Some(id.name.to_string()),
            Expression::ArrowFunctionExpression(a) if a.params.items.is_empty() && a.expression => {
                match a.body.statements.first() {
                    Some(Statement::ExpressionStatement(s)) => match &s.expression {
                        Expression::Identifier(id) => Some(id.name.to_string()),
                        _ => None,
                    },
                    _ => None,
                }
            }
            _ => None,
        };
        match local {
            Some(local) => {
                if let Some(scope) = self.scopes.last_mut() {
                    scope.pending_exports.push((exported, local));
                }
            }
            None => {
                let val = self.eval(expr, 0);
                if val != Val::Unknown {
                    self.out.exports.entry(exported).or_insert(val);
                }
            }
        }
    }

    fn inspect_call(&mut self, call: &CallExpression<'_>) {
        if self.track_append(call) {
            return;
        }
        self.track_exports(call);
        let callee = unwrap_callee(&call.callee);

        let eval_args = |w: &Self| -> Vec<Val> {
            call.arguments
                .iter()
                .map(|a| a.as_expression().map_or(Val::Unknown, |e| w.eval(e, 0)))
                .collect()
        };
        match self.eval(callee, 0) {
            Val::Func(id) => {
                let args = eval_args(self);
                self.out.calls.push((Callee::Local(id), args));
            }
            Val::Ext(name) => {
                let args = eval_args(self);
                self.out.calls.push((Callee::External(name), args));
            }
            _ => {}
        }

        let Some(name) = callee_name(callee) else { return };
        let Some(first) = call.arguments.first().and_then(Argument::as_expression) else {
            return;
        };
        let second = call.arguments.get(1).and_then(Argument::as_expression);

        if name == "fetch" {
            let init = second.map(|e| self.eval(e, 0));
            let prop = |key: &str| match &init {
                Some(Val::Obj { fields, .. }) => fields.iter().find(|f| f.name == key).map(|f| f.val.clone()),
                _ => None,
            };
            let method = match prop("method") {
                Some(Val::Lit(Value::String(m))) => m.to_ascii_uppercase(),
                Some(_) => return,
                None => "GET".to_string(),
            };
            let url = self.eval(first, 0);
            self.record(method, url, prop("body"), false);
            return;
        }

        let is_member = matches!(callee, Expression::StaticMemberExpression(_));
        let verb = crate::js_ast::prefixed_http_helper_verb(name)
            .or_else(|| if is_member { crate::js_ast::exact_http_verb(name) } else { None });
        if let Some(verb) = verb {
            let url = self.eval(first, 0);
            let body = second
                .filter(|_| !matches!(verb, "GET" | "DELETE" | "HEAD" | "OPTIONS"))
                .map(|e| self.eval(e, 0));
            let is_form = name.to_ascii_lowercase().contains("form");
            self.record(verb.to_string(), url, body, is_form);
            return;
        }

        // SWR / React Query style hook: `useX("/api/items", getFetcher)`
        if let Some(fetcher) = second.and_then(|e| callee_name(unwrap_callee(e)))
            && let Some(verb) = crate::js_ast::prefixed_http_helper_verb(fetcher)
        {
            let url = self.eval(first, 0);
            self.record(verb.to_string(), url, None, false);
        }
    }

    fn record(&mut self, method: String, url: Val, body: Option<Val>, multipart: bool) {
        // Keep URLs that are literal or that a caller may still supply.
        if !is_url_literal(&url) && param_owner(&url).is_none() {
            return;
        }
        let owner = param_owner(&url)
            .or_else(|| body.as_ref().and_then(param_owner))
            .or_else(|| self.current_function());
        self.out.endpoints.push(RawEndpoint {
            owner,
            method,
            url,
            body,
            multipart,
        });
    }
}

impl<'a> Visit<'a> for Walker<'_, '_> {
    fn visit_program(&mut self, it: &Program<'a>) {
        self.hoist(&it.body);
        walk::walk_program(self, it);
    }

    fn visit_function_body(&mut self, it: &FunctionBody<'a>) {
        self.hoist(&it.statements);
        walk::walk_function_body(self, it);
    }

    fn visit_function(&mut self, it: &Function<'a>, _flags: ScopeFlags) {
        let hoisted = it.id.as_ref().and_then(|id| match self.lookup(id.name.as_str()) {
            Some(Val::Func(f)) if it.is_declaration() => Some(*f),
            _ => None,
        });
        let id = match hoisted {
            Some(id) => id,
            None => self.new_function(it.span),
        };
        let saved = self.enter_function(id, &it.params);
        if let Some(body) = &it.body {
            self.visit_function_body(body);
        }
        self.leave_function(saved);
    }

    fn visit_arrow_function_expression(&mut self, it: &ArrowFunctionExpression<'a>) {
        let id = self.new_function(it.span);
        self.visit_arrow(it, id);
    }

    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        let Some(init) = &it.init else {
            if let BindingPatternKind::BindingIdentifier(id) = &it.id.kind {
                self.bind(id.name.as_str(), Val::Unknown);
            }
            return;
        };
        if let BindingPatternKind::BindingIdentifier(name) = &it.id.kind {
            // Bind functions before visiting so recursion and later calls see the same id.
            match init {
                Expression::ArrowFunctionExpression(arrow) => {
                    let id = self.new_function(arrow.span);
                    self.bind(name.name.as_str(), Val::Func(id));
                    self.visit_arrow(arrow, id);
                    return;
                }
                Expression::FunctionExpression(func) => {
                    let id = self.new_function(func.span);
                    self.bind(name.name.as_str(), Val::Func(id));
                    let saved = self.enter_function(id, &func.params);
                    if let Some(body) = &func.body {
                        self.visit_function_body(body);
                    }
                    self.leave_function(saved);
                    return;
                }
                _ => {}
            }
        }
        self.visit_expression(init);
        let val = self.eval(init, 0);
        self.bind_pattern(&it.id, val);
    }

    fn visit_return_statement(&mut self, it: &ReturnStatement<'a>) {
        walk::walk_return_statement(self, it);
        if let Some(arg) = &it.argument {
            let val = self.eval(arg, 0);
            self.record_return(val);
        }
    }

    fn visit_if_statement(&mut self, it: &IfStatement<'a>) {
        self.visit_expression(&it.test);
        self.cond_depth += 1;
        self.visit_statement(&it.consequent);
        if let Some(alt) = &it.alternate {
            self.visit_statement(alt);
        }
        self.cond_depth -= 1;
    }

    fn visit_logical_expression(&mut self, it: &LogicalExpression<'a>) {
        self.visit_expression(&it.left);
        self.cond_depth += 1;
        self.visit_expression(&it.right);
        self.cond_depth -= 1;
    }

    fn visit_conditional_expression(&mut self, it: &ConditionalExpression<'a>) {
        self.visit_expression(&it.test);
        self.cond_depth += 1;
        self.visit_expression(&it.consequent);
        self.visit_expression(&it.alternate);
        self.cond_depth -= 1;
    }

    fn visit_assignment_expression(&mut self, it: &AssignmentExpression<'a>) {
        self.visit_expression(&it.right);
        match (&it.left, it.operator) {
            (AssignmentTarget::AssignmentTargetIdentifier(id), AssignmentOperator::Addition) => {
                let right = self.eval(&it.right, 0);
                if let Some((target, conditional)) = self.lookup_mut(id.name.as_str())
                    && is_stringy(target)
                {
                    let right = if conditional { optional(right) } else { right };
                    let left = std::mem::replace(target, Val::Unknown);
                    *target = concat(left, "param".to_string(), right, "param".to_string());
                }
            }
            (AssignmentTarget::AssignmentTargetIdentifier(id), AssignmentOperator::Assign) => {
                let right = self.eval(&it.right, 0);
                if let Some((target, conditional)) = self.lookup_mut(id.name.as_str()) {
                    let previous = std::mem::replace(target, Val::Unknown);
                    *target = if conditional { choose(previous, right) } else { right };
                }
            }
            (AssignmentTarget::StaticMemberExpression(m), AssignmentOperator::Assign) => {
                if let Expression::Identifier(id) = &m.object {
                    let right = self.eval(&it.right, 0);
                    if let Some((Val::Obj { fields, .. }, conditional)) = self.lookup_mut(id.name.as_str()) {
                        set_field(fields, m.property.name.to_string(), right, conditional);
                    }
                }
            }
            _ => {}
        }
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        self.inspect_call(it);
        walk::walk_call_expression(self, it);
    }

    fn visit_export_named_declaration(&mut self, it: &ExportNamedDeclaration<'a>) {
        walk::walk_export_named_declaration(self, it);
        let mut pairs: Vec<(String, String)> = Vec::new();
        match &it.declaration {
            Some(oxc_ast::ast::Declaration::FunctionDeclaration(f)) => {
                if let Some(id) = &f.id {
                    pairs.push((id.name.to_string(), id.name.to_string()));
                }
            }
            Some(oxc_ast::ast::Declaration::VariableDeclaration(v)) => {
                for d in &v.declarations {
                    if let BindingPatternKind::BindingIdentifier(id) = &d.id.kind {
                        pairs.push((id.name.to_string(), id.name.to_string()));
                    }
                }
            }
            _ => {}
        }
        for spec in &it.specifiers {
            if let (ModuleExportName::IdentifierReference(local), exported) = (&spec.local, spec.exported.name()) {
                pairs.push((exported.to_string(), local.name.to_string()));
            }
        }
        if let Some(scope) = self.scopes.last_mut() {
            scope.pending_exports.extend(pairs);
        }
    }

    fn visit_import_declaration(&mut self, it: &oxc_ast::ast::ImportDeclaration<'a>) {
        for spec in it.specifiers.iter().flatten() {
            let (local, val) = match spec {
                oxc_ast::ast::ImportDeclarationSpecifier::ImportSpecifier(s) => {
                    (&s.local, Val::Ext(s.imported.name().to_string()))
                }
                oxc_ast::ast::ImportDeclarationSpecifier::ImportNamespaceSpecifier(s) => (&s.local, Val::Module),
                oxc_ast::ast::ImportDeclarationSpecifier::ImportDefaultSpecifier(s) => (&s.local, Val::Unknown),
            };
            self.bind(local.name.as_str(), val);
        }
    }
}

impl Walker<'_, '_> {
    fn visit_arrow(&mut self, it: &ArrowFunctionExpression<'_>, id: FnId) {
        let saved = self.enter_function(id, &it.params);
        self.visit_function_body(&it.body);
        if it.expression
            && let Some(Statement::ExpressionStatement(s)) = it.body.statements.first()
        {
            let val = self.eval(&s.expression, 0);
            self.record_return(val);
        }
        self.leave_function(saved);
    }
}

fn optional(val: Val) -> Val {
    match val {
        v @ Val::Opt(_) => v,
        v => Val::Opt(Box::new(v)),
    }
}

/// Value whose content is unknown but whose type is that of `val`.
fn typed(val: &Val) -> Val {
    match value_type(val) {
        FieldType::Unknown => Val::Unknown,
        t => Val::Typed(t),
    }
}

/// Merges the two outcomes of a branch.
fn choose(a: Val, b: Val) -> Val {
    let is_empty = |v: &Val| match v {
        Val::Lit(Value::Null) => true,
        Val::Lit(Value::String(s)) => s.is_empty(),
        Val::Obj { fields, open } => fields.is_empty() && !open,
        _ => false,
    };
    if a == b {
        return a;
    }
    let is_separator = |v: &Val| matches!(v, Val::Lit(Value::String(s)) if s == "?" || s == "&");
    if is_separator(&a) && is_separator(&b) {
        return Val::Lit(json!("?"));
    }
    match (a, b) {
        (a, b) if is_empty(&b) => optional(a),
        (a, b) if is_empty(&a) => optional(b),
        (Val::Obj { fields: mut fa, open: oa }, Val::Obj { fields: fb, open: ob }) => {
            for f in &mut fa {
                if !fb.iter().any(|g| g.name == f.name) {
                    f.optional = true;
                }
            }
            for f in fb {
                match fa.iter_mut().find(|g| g.name == f.name) {
                    Some(existing) => {
                        let previous = std::mem::replace(&mut existing.val, Val::Unknown);
                        existing.val = choose(previous, f.val);
                        existing.optional |= f.optional;
                    }
                    None => fa.push(Field { optional: true, ..f }),
                }
            }
            Val::Obj { fields: fa, open: oa || ob }
        }
        // Two URL variants: the longer one carries the optional query string.
        (Val::Tpl(a), Val::Tpl(b)) => Val::Tpl(if a.len() >= b.len() { a } else { b }),
        // `cond ? `${url}?code=${c}` : url`: everything after `url` is optional.
        (Val::Tpl(parts), other) | (other, Val::Tpl(parts))
            if matches!(parts.first(), Some(Part::Dyn(_, first)) if *first == other) =>
        {
            Val::Tpl(
                parts
                    .into_iter()
                    .enumerate()
                    .map(|(i, part)| match part {
                        part if i == 0 => part,
                        Part::Text(t) => Part::Dyn("param".to_string(), optional(Val::Lit(json!(t)))),
                        Part::Dyn(n, v) => Part::Dyn(n, optional(v)),
                    })
                    .collect(),
            )
        }
        (a @ (Val::Tpl(_) | Val::Search { .. }), _) => a,
        (_, b @ (Val::Tpl(_) | Val::Search { .. })) => b,
        (a, b) => match join_types(value_type(&a), value_type(&b)) {
            FieldType::Unknown => Val::Unknown,
            t => Val::Typed(t),
        },
    }
}

fn is_stringy(val: &Val) -> bool {
    matches!(
        val,
        Val::Tpl(_) | Val::Lit(Value::String(_)) | Val::Typed(FieldType::String) | Val::Search { .. }
    )
}

fn is_url_literal(val: &Val) -> bool {
    let is_url = |s: &str| {
        (s.starts_with('/') && !s.starts_with("//")) || s.starts_with("https://") || s.starts_with("http://")
    };
    match val {
        Val::Lit(Value::String(s)) => is_url(s),
        Val::Tpl(parts) => match parts.first() {
            Some(Part::Text(t)) => is_url(t),
            Some(Part::Dyn(_, v)) => is_url_literal(v),
            None => false,
        },
        Val::Opt(v) => is_url_literal(v),
        _ => false,
    }
}

fn concat(left: Val, left_name: String, right: Val, right_name: String) -> Val {
    let mut parts = Vec::new();
    for (val, name) in [(left, left_name), (right, right_name)] {
        match val {
            Val::Tpl(inner) => parts.extend(inner),
            Val::Lit(Value::String(s)) => parts.push(Part::Text(s)),
            other => parts.push(Part::Dyn(name, other)),
        }
    }
    simplify_template(parts)
}

fn simplify_template(parts: Vec<Part>) -> Val {
    let mut out: Vec<Part> = Vec::new();
    for part in parts {
        let part = match part {
            Part::Dyn(_, Val::Lit(Value::String(s))) => Part::Text(s),
            other => other,
        };
        match (out.last_mut(), part) {
            (Some(Part::Text(prev)), Part::Text(next)) => prev.push_str(&next),
            (_, part) => out.push(part),
        }
    }
    match out.as_slice() {
        [] => Val::Lit(json!("")),
        [Part::Text(s)] => Val::Lit(json!(s)),
        _ => Val::Tpl(out),
    }
}

fn set_field(fields: &mut Vec<Field>, name: String, val: Val, optional: bool) {
    match fields.iter_mut().find(|f| f.name == name) {
        Some(existing) => {
            existing.val = if optional {
                let previous = std::mem::replace(&mut existing.val, Val::Unknown);
                choose(previous, val)
            } else {
                existing.optional = false;
                val
            };
        }
        None => fields.push(Field { name, val, optional }),
    }
}

fn property_key(key: &PropertyKey<'_>) -> Option<String> {
    match key {
        PropertyKey::StaticIdentifier(id) => Some(id.name.to_string()),
        PropertyKey::StringLiteral(s) => Some(s.value.to_string()),
        _ => None,
    }
}

/// Strips parentheses and the `(0, x.fn)` comma form.
fn unwrap_callee<'e, 'a>(expr: &'e Expression<'a>) -> &'e Expression<'a> {
    match expr {
        Expression::ParenthesizedExpression(p) => unwrap_callee(&p.expression),
        Expression::SequenceExpression(s) => s.expressions.last().map_or(expr, unwrap_callee),
        Expression::TSNonNullExpression(t) => unwrap_callee(&t.expression),
        _ => expr,
    }
}

fn callee_name<'e>(expr: &'e Expression<'_>) -> Option<&'e str> {
    match expr {
        Expression::Identifier(id) => Some(id.name.as_str()),
        Expression::StaticMemberExpression(m) => Some(m.property.name.as_str()),
        _ => None,
    }
}

fn placeholder_name(expr: &Expression<'_>) -> String {
    crate::js_ast::extract_placeholder_name(expr)
}

/// Recognizes a password login request, returning `(username field, password field)`.
pub fn login_fields(shape: &RequestShape) -> Option<(&FieldShape, &FieldShape)> {
    let path = shape.path.to_ascii_lowercase();
    let is_login = path
        .split('/')
        .any(|s| matches!(s, "login" | "signin" | "sign-in" | "log-in" | "authenticate" | "session" | "sessions"));
    if shape.method != "POST" || !is_login || path.contains("signup") || path.contains("register") {
        return None;
    }
    let find = |pred: fn(&str) -> bool| {
        shape
            .body
            .iter()
            .find(|f| f.constant.is_none() && pred(&f.name.trim_start_matches('/').to_ascii_lowercase()))
    };
    let password = find(|n| is_password_name(n) && !n.contains("confirm"))?;
    let username = find(|n| matches!(n, "username" | "user_name" | "email" | "login" | "user" | "identifier" | "emailorusername"))?;
    Some((username, password))
}

/// `true` when a field name denotes a password (`passwordMd5`, `new_password`, `pwd`).
pub fn is_password_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("password") || lower.contains("passwd") || lower == "pwd"
}

/// Set of literal fields a login request must also carry.
pub fn login_constants(shape: &RequestShape) -> Vec<(String, Value)> {
    let mut seen = BTreeSet::new();
    shape
        .body
        .iter()
        .filter_map(|f| f.constant.clone().map(|c| (f.name.clone(), c)))
        .filter(|(n, _)| seen.insert(n.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shapes(sources: &[&str]) -> BTreeMap<String, RequestShape> {
        let mut c = ShapeCollector::default();
        for (i, s) in sources.iter().enumerate() {
            c.add_source(s, &format!("chunk{i}.js"));
        }
        c.finish()
            .into_iter()
            .map(|s| (format!("{} {}", s.method, s.path), s))
            .collect()
    }

    fn field<'a>(fields: &'a [FieldShape], name: &str) -> &'a FieldShape {
        fields
            .iter()
            .find(|f| f.name == name)
            .unwrap_or_else(|| panic!("missing field '{name}' in {fields:?}"))
    }

    const API: &str = r#"
        (globalThis.TURBOPACK||=[]).push([1, 542, t => {
          t.s(["credentialLogin",()=>O,"savePat",()=>eU,"createStat",()=>tv,"listPosts",()=>L,"patchSession",()=>P,"copyIt",()=>K,"uploadPhoto",()=>U,"note",()=>N,"progress",()=>G]);
          var o=t.i(995160), a=t.i(586914);
          async function O(t,r){let n=s(r),i=await (0,o.postEndpoint)("/api/v2/auth/login",{platform:"web",username:t,passwordMd5:n});return i}
          function s(t){return(0,a.createHash)("md5").update(t).digest("hex")}
          async function eU(t){return await (0,o.postEndpoint)("/api/v2/tokens",t)}
          async function tv(t,e){return await (0,o.postEndpoint)(`/api/v2/user/body-stats?timezone_offset=${e}`,{data:t})}
          async function L(t,e=0,r=5){let n=Math.floor(e/r),i=`/api/v2/posts/${t.row_id}/comments`,a=`?feed=${t.kind}&page=${n}&limit=${r}`;return await (0,o.getEndpoint)(i+a)}
          async function P(t,e,r){return await (0,o.patchEndpoint)(`/api/v2/sessions/${t.id}`,{data:{[e]:r}})}
          async function K(t,e,n){let i={resources:e};return n&&(i.from=n.from),await (0,o.postEndpoint)(`/api/v2/routines/${t}?method=copy`,i)}
          async function U(t,e){let r=new FormData;return r.append("attachment",e),await (0,o.postFormEndpoint)(`/api/v2/exercises/${t}/photos`,r)}
          async function N(t,e){let r=e.getTime()/1e3;return await (0,o.postEndpoint)("/api/v2/notes",{content:t,log_time:r,...e?{date:e}:{}})}
          async function G(t,e){let i=new URLSearchParams;void 0!==t&&i.append("page_index",t.toString());let a=`/api/v2/media${i.toString()?"?"+i.toString():""}`;return await (0,o.getEndpoint)(a)}
        }]);"#;

    #[test]
    fn recovers_bodies_queries_constants_and_md5_login() {
        let s = shapes(&[API]);
        let login = &s["POST /api/v2/auth/login"];
        assert_eq!(login.operation.as_deref(), Some("credentialLogin"));
        assert_eq!(field(&login.body, "/platform").constant, Some(json!("web")));
        assert_eq!(field(&login.body, "/passwordMd5").ty, FieldType::Md5);
        let (user, pass) = login_fields(login).expect("login shape");
        assert_eq!((user.name.as_str(), pass.name.as_str()), ("/username", "/passwordMd5"));
        assert_eq!(login_constants(login), vec![("/platform".to_string(), json!("web"))]);

        let posts = &s["GET /api/v2/posts/{row_id}/comments"];
        assert!(field(&posts.query, "feed").required);
        assert_eq!(field(&posts.query, "page").ty, FieldType::Integer);
        assert!(!field(&posts.query, "limit").required, "defaulted parameter is optional");

        let copy = &s["POST /api/v2/routines/{t}"];
        assert_eq!(field(&copy.query, "method").constant, Some(json!("copy")));
        assert!(field(&copy.body, "/resources").required);
        assert!(!field(&copy.body, "/from").required);

        assert!(s["POST /api/v2/exercises/{t}/photos"].multipart);
        assert_eq!(s["POST /api/v2/exercises/{t}/photos"].body[0].name, "/attachment");

        let note = &s["POST /api/v2/notes"];
        assert_eq!(field(&note.body, "/log_time").ty, FieldType::Number);
        assert!(!field(&note.body, "/date").required);

        assert!(!field(&s["GET /api/v2/media"].query, "page_index").required);
        // A computed key leaves the object open: the caller supplies it.
        assert_eq!(field(&s["PATCH /api/v2/sessions/{id}"].body, "/data").ty, FieldType::Object);
    }

    #[test]
    fn callers_in_other_bundles_refine_opaque_bodies() {
        let caller = r#"(globalThis.TURBOPACK||=[]).push([2, 7, e => {
            var b=e.i(542);
            async function go(t){let l=Number(t);await (0,b.savePat)({name:"x",expires_in_days:l});await (0,b.createStat)({weight:1.5},"+08:00")}
        }]);"#;
        let s = shapes(&[API, caller]);
        let pat = &s["POST /api/v2/tokens"];
        assert_eq!(field(&pat.body, "").ty, FieldType::Object);
        assert_eq!(field(&pat.body, "/expires_in_days").ty, FieldType::Number);
        assert_eq!(field(&pat.body, "/name").constant, None, "caller literals are not constants");
        let stat = &s["POST /api/v2/user/body-stats"];
        assert_eq!(field(&stat.body, "/data/weight").ty, FieldType::Number);
        assert_eq!(field(&stat.query, "timezone_offset").ty, FieldType::String);
    }

    #[test]
    fn local_wrappers_swr_hooks_and_exported_query_constants_resolve() {
        let consts = r#"P.push([3, 119, e => {
            let a={expand:["days.sets","user"],sort:["idx"]},l=new URLSearchParams(a).toString();
            e.s(["defaultParams",0,l])
        }]);"#;
        let app = r#"P.push([4, 9, e => {
            var a=e.i(995160),s=e.i(119);
            let w=(u,t)=>t?`${u}&code=${t}`:u;
            let p=async(e,t,v)=>await (0,a.patchFetcher)(e,{data:{[t]:v}});
            let q=async(e,t,v,c)=>await p(w(`/api/days/${e}?${s.defaultParams}`,c),t,v);
            let g=async(e,i=s.defaultParams)=>{let z=""===i?`/api/routines/${e}`:`/api/routines/${e}?${i}`;return await (0,a.getEndpoint)(z)};
            let h=()=>useSWR("/api/user/settings",a.getFetcherRaw);
        }]);"#;
        let s = shapes(&[consts, app]);
        let day = &s["PATCH /api/days/{e}"];
        assert_eq!(field(&day.body, "/data").ty, FieldType::Object);
        assert_eq!(field(&day.query, "sort").constant, Some(json!("idx")), "the URL is built here, not by a caller");
        let routine = &s["GET /api/routines/{e}"];
        assert_eq!(field(&routine.query, "expand").constant, Some(json!("days.sets,user")));
        assert!(s.contains_key("GET /api/user/settings"));
    }

    #[test]
    fn url_wrappers_with_optional_suffixes_keep_the_route() {
        let app = r#"P.push([5, 9, e => {
            var a=e.i(995160);
            let l=(e,t)=>t?`${e}${e.includes("?")?"&":"?"}code=${encodeURIComponent(t)}`:e;
            let p=async(e,t,s)=>await (0,a.patchFetcher)(e,{data:{[t]:s}});
            let x=async(e,t,s,d)=>await p(l(`/api/day_exercises/${e}`,d),t,s);
            let r=async(v,m)=>await (0,a.postFetcher)(l(`/api/routines/${v?.id}/days`,m),{data:{name:"New Day"}});
            let d=async(e,m)=>await (0,a.deleteFetcher)(l(`/api/days/${e}?expand=sets`,m));
            let q=async(m)=>await (0,a.getFetcher)(l("/api/plans",m));
        }]);"#;
        let s = shapes(&[app]);
        assert!(s.contains_key("PATCH /api/day_exercises/{e}"), "{:?}", s.keys());
        let add = &s["POST /api/routines/{id}/days"];
        assert!(!field(&add.query, "code").required);
        let del = &s["DELETE /api/days/{e}"];
        assert_eq!(field(&del.query, "expand").constant, Some(json!("sets")));
        assert!(!field(&del.query, "code").required);
        assert!(s.contains_key("GET /api/plans"));
    }

    #[test]
    fn fetch_init_objects_and_unparseable_sources_are_handled() {
        let s = shapes(&[
            "async function a(x){await fetch('/api/items',{method:'post',body:JSON.stringify({title:x,done:!1})})}",
            "%%% not js",
        ]);
        let item = &s["POST /api/items"];
        assert!(item.sends_json);
        assert_eq!(field(&item.body, "/done").constant, Some(json!(false)));
        assert!(field(&item.body, "/title").required);
    }
}
