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
    AssignmentOperator, AssignmentTarget, BinaryOperator, BindingPattern, CallExpression,
    ChainElement, ClassBody, ClassElement, ConditionalExpression, Declaration,
    ExportDeclaration, ExportDefaultDeclarationKind, ExportNamedDeclaration, Expression, ForStatementInit,
    FormalParameters, Function, FunctionBody, IfStatement, JSXAttributeItem, JSXAttributeValue,
    JSXChild, JSXElement, JSXExpression, LogicalExpression, ModuleExportName, NewExpression,
    ObjectPropertyKind, Program, PropertyKey, ReturnStatement, Statement, UnaryOperator,
    VariableDeclarator,
};
use oxc_parser::Parser;
use oxc_span::SourceType;
use crate::js_ast::FxHashMap;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

/// Static sentinel for zero-allocation unresolved references.
static UNKNOWN_VAL: Val = Val::Unknown;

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
type StrId = u32;

/// Compact string interner for template literal text and placeholder names,
/// avoiding thousands of duplicate `String` heap allocations across repeated call sites.
#[derive(Debug, Default)]
struct StrPool {
    strings: Vec<String>,
    index: FxHashMap<String, StrId>,
}

impl StrPool {
    fn intern(&mut self, s: &str) -> StrId {
        if let Some(&id) = self.index.get(s) {
            return id;
        }
        let id = u32::try_from(self.strings.len()).unwrap_or(u32::MAX);
        let owned = s.to_string();
        self.strings.push(owned.clone());
        self.index.insert(owned, id);
        id
    }

    fn get(&self, id: StrId) -> &str {
        self.strings.get(id as usize).map_or("", String::as_str)
    }

    fn extend_from(&mut self, other: Self) -> u32 {
        let offset = u32::try_from(self.strings.len()).unwrap_or(u32::MAX);
        for s in other.strings {
            let id = u32::try_from(self.strings.len()).unwrap_or(u32::MAX);
            self.strings.push(s.clone());
            self.index.entry(s).or_insert(id);
        }
        offset
    }
}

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
    Text(StrId),
    Dyn(StrId, Val),
}

#[derive(Debug, Clone, Default)]
struct FnInfo {
    ret: Option<Val>,
    is_md5: bool,
}

#[derive(Debug, Clone)]
struct RawEndpoint {
    owner: Option<FnId>,
    method: Cow<'static, str>,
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
    strings: StrPool,
}

impl ShapeCollector {
    /// Records wrappers, HTTP calls, and call sites from an already-parsed `oxc` `Program`.
    pub(crate) fn add_program<'p, 'a>(&mut self, source: &str, program: &'p oxc_ast::ast::Program<'a>) {
        let mut walker = Walker {
            out: self,
            ast: None,
            source,
            has_md5: memchr::memmem::find(source.as_bytes(), b"md5").is_some(),
            has_fetch_shadow: false,
            total_lazy: 0,
            scopes: vec![Scope::default()],
            scope_pool: Vec::new(),
            cond_depth: 0,
        };
        walker.walk_program(program);
        walker.close_scope();
    }

    /// Single-pass fused AST walk collecting both request shapes and AST endpoint candidates.
    pub(crate) fn add_program_with_ast<'a>(
        &mut self,
        source: &str,
        program: &oxc_ast::ast::Program<'a>,
        ast: &mut crate::js_ast::AstEndpointExtractor<'a>,
    ) {
        let mut walker = Walker {
            out: self,
            ast: Some(ast),
            source,
            has_md5: memchr::memmem::find(source.as_bytes(), b"md5").is_some(),
            has_fetch_shadow: false,
            total_lazy: 0,
            scopes: vec![Scope::default()],
            scope_pool: Vec::new(),
            cond_depth: 0,
        };
        walker.walk_program(program);
        walker.close_scope();
    }

    /// Deterministically merges another `ShapeCollector` (from a parallel bundle worker)
    /// into `self`, rebasing all local `FnId` and `StrId` indices.
    pub(crate) fn merge(&mut self, other: Self) {
        let offset = self.functions.len();
        if offset == 0 && self.endpoints.is_empty() && self.calls.is_empty() && self.exports.is_empty() {
            *self = other;
            return;
        }
        let str_offset = self.strings.extend_from(other.strings);
        self.functions.extend(other.functions.into_iter().map(|mut f| {
            if let Some(ref mut ret) = f.ret {
                rebase_val(ret, offset, str_offset);
            }
            f
        }));
        self.endpoints.extend(other.endpoints.into_iter().map(|mut ep| {
            if let Some(ref mut owner) = ep.owner {
                *owner += offset;
            }
            rebase_val(&mut ep.url, offset, str_offset);
            if let Some(ref mut body) = ep.body {
                rebase_val(body, offset, str_offset);
            }
            ep
        }));
        self.calls.extend(other.calls.into_iter().map(|(callee, mut args)| {
            let callee = match callee {
                Callee::Local(id) => Callee::Local(id + offset),
                Callee::External(name) => Callee::External(name),
            };
            for a in &mut args {
                rebase_val(a, offset, str_offset);
            }
            (callee, args)
        }));
        for (k, mut v) in other.exports {
            self.exports.entry(k).or_insert_with(|| {
                rebase_val(&mut v, offset, str_offset);
                v
            });
        }
    }

    /// Parses one bundle and records its wrappers, HTTP calls, and call sites. Unparseable input is
    /// ignored; route discovery reports it separately.
    pub fn add_source(&mut self, source: &str, filename: &str) {
        let base = SourceType::from_path(filename).unwrap_or_else(|_| SourceType::tsx());
        for module in [true, false] {
            let allocator = Allocator::default();
            let parsed = Parser::new(&allocator, source, base.with_module(module)).parse();
            if parsed.fatal_error {
                continue;
            }
            self.add_program(source, &parsed.program);
            return;
        }
    }

    /// Links callers to wrappers and returns shapes sorted by method and path.
    pub fn finish(self) -> Vec<RequestShape> {
        let has_calls = !self.calls.is_empty();
        let mut local_calls: FxHashMap<FnId, Vec<&[Val]>> = FxHashMap::default();
        let mut external_calls: FxHashMap<&str, Vec<&[Val]>> = FxHashMap::default();
        if has_calls {
            for (callee, args) in &self.calls {
                match callee {
                    Callee::Local(id) => local_calls.entry(*id).or_default().push(args.as_slice()),
                    Callee::External(name) => {
                        external_calls.entry(name.as_str()).or_default().push(args.as_slice());
                    }
                }
            }
        }
        let mut names: FxHashMap<FnId, &str> = FxHashMap::default();
        for (name, val) in &self.exports {
            if let Val::Func(id) = val
                && name != "default"
            {
                names.entry(*id).or_insert(name.as_str());
            }
        }

        // Accumulate in O(1) FxHashMap<method, FxHashMap<structural_key, RequestShape>>,
        // then sort at the end for exact lexicographical `(method, structural_key)` ordering.
        let mut merged: FxHashMap<Cow<'static, str>, FxHashMap<String, RequestShape>> =
            FxHashMap::default();
        let mut parts_buf: Vec<(FlatPart<'_>, bool)> = Vec::with_capacity(16);
        let mut path_buf = String::with_capacity(64);
        let mut pair_buf = String::with_capacity(32);
        let mut key_buf = String::with_capacity(64);
        let mut query_buf: Vec<TempField<'_>> = Vec::with_capacity(8);
        let mut body_buf: Vec<TempField<'_>> = Vec::with_capacity(8);
        let mut instances = 0usize;

        // Lossless fast-path deduplication for repeated simple template endpoints when no wrapper
        // calls exist (`!has_calls`): two `Val::Tpl`s with identical `(method, op_name, [(is_dyn, str_id)...])`
        // where every dynamic part is `Val::Param(..)` produce byte-identical path/query/operation shapes.
        type SimpleTplDedupMap<'a> = FxHashMap<
            (Cow<'static, str>, Option<&'a str>),
            crate::js_ast::FxHashSet<Vec<u32>>,
        >;
        let mut seen_simple: SimpleTplDedupMap<'_> = FxHashMap::default();
        let mut simple_key_buf: Vec<u32> = Vec::with_capacity(8);

        for ep in &self.endpoints {
            let op_name = ep.owner.and_then(|id| names.get(&id).copied());
            let is_simple_tpl = if !has_calls && ep.body.is_none() && !ep.multipart {
                extract_simple_tpl_key(&ep.url, &mut simple_key_buf)
            } else {
                false
            };
            if is_simple_tpl
                && seen_simple
                    .get(&(ep.method.clone(), op_name))
                    .is_some_and(|set| set.contains(simple_key_buf.as_slice()))
            {
                continue;
            }
            parts_buf.clear();
            let shaped = self.merge_endpoint_into(
                ep,
                &ep.url,
                ep.body.as_ref(),
                true,
                op_name,
                &mut parts_buf,
                &mut path_buf,
                &mut pair_buf,
                &mut key_buf,
                &mut query_buf,
                &mut body_buf,
                &mut merged,
            );
            if is_simple_tpl {
                let set = seen_simple
                    .entry((ep.method.clone(), op_name))
                    .or_default();
                if !set.contains(simple_key_buf.as_slice()) {
                    set.insert(simple_key_buf.clone());
                }
            }

            if !has_calls {
                continue;
            }
            let Some(owner) = ep.owner else { continue };
            let has_local = local_calls.contains_key(&owner);
            let has_ext = op_name.is_some_and(|n| external_calls.contains_key(n));
            if !has_local && !has_ext {
                continue;
            }
            if !(mentions(&ep.url, owner) || ep.body.as_ref().is_some_and(|b| mentions(b, owner))) {
                continue;
            }

            // The flag marks an ancestor that already gave a shape, making its callers examples.
            type FrontierItem = (Option<FnId>, Val, Option<Val>, usize, bool);
            let mut frontier: Vec<FrontierItem> = Vec::new();
            let push_callers = |frontier: &mut Vec<FrontierItem>,
                                instances: &mut usize,
                                target_owner: FnId,
                                url: &Val,
                                body: Option<&Val>,
                                depth: usize,
                                refines: bool| {
                if let Some(call_list) = local_calls.get(&target_owner) {
                    for args in call_list {
                        *instances += 1;
                        if *instances > MAX_INSTANCES {
                            break;
                        }
                        let next_owner = args.iter().find_map(param_owner);
                        frontier.push((
                            next_owner,
                            substitute(url, target_owner, args, 0, &self.strings),
                            body.map(|b| substitute(b, target_owner, args, 0, &self.strings)),
                            depth + 1,
                            refines,
                        ));
                    }
                }
                if let Some(name) = names.get(&target_owner)
                    && let Some(call_list) = external_calls.get(name)
                {
                    for args in call_list {
                        *instances += 1;
                        if *instances > MAX_INSTANCES {
                            break;
                        }
                        let next_owner = args.iter().find_map(param_owner);
                        frontier.push((
                            next_owner,
                            substitute(url, target_owner, args, 0, &self.strings),
                            body.map(|b| substitute(b, target_owner, args, 0, &self.strings)),
                            depth + 1,
                            refines,
                        ));
                    }
                }
            };

            push_callers(
                &mut frontier,
                &mut instances,
                owner,
                &ep.url,
                ep.body.as_ref(),
                0,
                shaped,
            );

            while let Some((cur_owner, url, body, depth, refines)) = frontier.pop() {
                let mut local_parts: Vec<(FlatPart<'_>, bool)> = Vec::with_capacity(16);
                let mut local_query: Vec<TempField<'_>> = Vec::with_capacity(8);
                let mut local_body: Vec<TempField<'_>> = Vec::with_capacity(8);
                let produced = self.merge_endpoint_into(
                    ep,
                    &url,
                    body.as_ref(),
                    !refines,
                    op_name,
                    &mut local_parts,
                    &mut path_buf,
                    &mut pair_buf,
                    &mut key_buf,
                    &mut local_query,
                    &mut local_body,
                    &mut merged,
                );
                let cur_shaped = refines || produced;
                let Some(cur_owner) = cur_owner else { continue };
                if depth >= 3
                    || !(mentions(&url, cur_owner)
                        || body.as_ref().is_some_and(|b| mentions(b, cur_owner)))
                {
                    continue;
                }
                push_callers(
                    &mut frontier,
                    &mut instances,
                    cur_owner,
                    &url,
                    body.as_ref(),
                    depth,
                    cur_shaped,
                );
            }
        }
        let mut method_buckets: Vec<(Cow<'static, str>, FxHashMap<String, RequestShape>)> =
            merged.into_iter().collect();
        method_buckets.sort_by(|(a, _), (b, _)| a.cmp(b));
        let mut out = Vec::new();
        for (_, by_path) in method_buckets {
            let mut entries: Vec<(String, RequestShape)> = by_path.into_iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.cmp(b));
            out.extend(entries.into_iter().map(|(_, s)| s));
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn merge_endpoint_into<'a>(
        &'a self,
        ep: &RawEndpoint,
        url: &'a Val,
        body: Option<&'a Val>,
        is_base: bool,
        operation: Option<&str>,
        parts: &mut Vec<(FlatPart<'a>, bool)>,
        path_buf: &mut String,
        pair_buf: &mut String,
        key_buf: &mut String,
        query_buf: &mut Vec<TempField<'a>>,
        body_buf: &mut Vec<TempField<'a>>,
        merged: &mut FxHashMap<Cow<'static, str>, FxHashMap<String, RequestShape>>,
    ) -> bool {
        self.flatten_url(url, parts, 0);
        query_buf.clear();
        if !self.split_url_into(parts, path_buf, pair_buf, query_buf) {
            return false;
        }
        body_buf.clear();
        let mut multipart = ep.multipart;
        let mut sends_json = false;
        if let Some(body) = body {
            match self.resolve_ref(body, 0) {
                Val::Form { fields, open } => {
                    multipart = true;
                    for f in fields {
                        push_temp_field(
                            body_buf,
                            self.temp_field(
                                Cow::Owned(format!("/{}", escape_pointer(&f.name))),
                                &f.val,
                                !f.optional,
                            ),
                        );
                    }
                    if *open && body_buf.is_empty() {
                        push_temp_field(body_buf, unknown_temp_field(Cow::Borrowed("/file"), false));
                    }
                }
                _ if multipart => {
                    push_temp_field(body_buf, unknown_temp_field(Cow::Borrowed("/file"), false));
                }
                other => {
                    sends_json = true;
                    self.body_fields("", other, true, body_buf, 0);
                }
            }
        }
        if !is_base {
            // A literal at one call site is an example, not a constant of the endpoint.
            for f in body_buf.iter_mut().chain(query_buf.iter_mut()) {
                f.constant = None;
            }
        }

        structural_key_into(path_buf, key_buf);
        if let Some(by_path) = merged.get_mut(&ep.method)
            && let Some(existing) = by_path.get_mut(key_buf.as_str())
        {
            if existing.operation.is_none()
                && let Some(op) = operation
            {
                existing.operation = Some(op.to_string());
            }
            existing.sends_json |= sends_json;
            existing.multipart |= multipart;
            if existing.path != *path_buf
                && existing.path.matches('{').count() == path_buf.matches('{').count()
                && placeholder_score(path_buf) > placeholder_score(&existing.path)
            {
                existing.path.clear();
                existing.path.push_str(path_buf);
            }
            if !existing.query.is_empty() || !query_buf.is_empty() {
                merge_temp_fields_drain(&mut existing.query, query_buf, is_base);
            }
            if !existing.body.is_empty() || !body_buf.is_empty() {
                merge_temp_fields_drain(&mut existing.body, body_buf, is_base);
            }
            return true;
        }

        let shape = RequestShape {
            method: ep.method.as_ref().to_string(),
            path: path_buf.clone(),
            operation: operation.map(str::to_string),
            query: query_buf.drain(..).map(TempField::into_field_shape).collect(),
            body: body_buf.drain(..).map(TempField::into_field_shape).collect(),
            sends_json,
            multipart,
        };
        merged
            .entry(ep.method.clone())
            .or_default()
            .insert(key_buf.clone(), shape);
        true
    }

    fn body_fields<'a>(
        &'a self,
        prefix: &str,
        val: &'a Val,
        required: bool,
        out: &mut Vec<TempField<'a>>,
        depth: usize,
    ) {
        match val {
            Val::Opt(inner) => {
                let inner = self.resolve_ref(inner, depth);
                self.body_fields(prefix, inner, false, out, depth + 1);
            }
            Val::Obj { fields, open } if depth < MAX_DEPTH && !(fields.is_empty() && !open && !prefix.is_empty()) => {
                if *open {
                    push_temp_field(
                        out,
                        TempField {
                            name: Cow::Owned(prefix.to_string()),
                            ty: FieldType::Object,
                            required: required && fields.is_empty(),
                            constant: None,
                        },
                    );
                }
                for f in fields {
                    let name = format!("{prefix}/{}", escape_pointer(&f.name));
                    let resolved = self.resolve_ref(&f.val, depth);
                    self.body_fields(&name, resolved, required && !f.optional, out, depth + 1);
                }
            }
            Val::Lit(Value::Null) if prefix.is_empty() => {}
            _ if prefix.is_empty() => push_temp_field(
                out,
                TempField {
                    name: Cow::Borrowed(""),
                    ty: FieldType::Object,
                    required,
                    constant: None,
                },
            ),
            _ => push_temp_field(out, self.temp_field(Cow::Owned(prefix.to_string()), val, required)),
        }
    }

    fn temp_field<'a>(&self, name: Cow<'a, str>, val: &Val, required: bool) -> TempField<'a> {
        let (val, required) = match val {
            Val::Opt(inner) => (self.resolve_ref(inner, 0), false),
            other => (self.resolve_ref(other, 0), required),
        };
        TempField {
            name,
            ty: value_type(val),
            required,
            constant: match val {
                // `undefined` and `null` placeholders carry no information.
                Val::Lit(v) if !v.is_null() => Some(v.clone()),
                Val::Obj { fields, open: false } if fields.is_empty() => Some(json!({})),
                _ => None,
            },
        }
    }

    /// Follows export references to their definition without cloning.
    fn resolve_ref<'a>(&'a self, val: &'a Val, depth: usize) -> &'a Val {
        match val {
            Val::Ext(name) if depth < MAX_DEPTH => match self.exports.get(name) {
                Some(v) if v != val => self.resolve_ref(v, depth + 1),
                _ => &UNKNOWN_VAL,
            },
            other => other,
        }
    }

    fn flatten_url<'a>(&'a self, val: &'a Val, out: &mut Vec<(FlatPart<'a>, bool)>, depth: usize) {
        self.flatten_url_opt(val, "param", false, out, depth);
    }

    fn flatten_url_opt<'a>(
        &'a self,
        val: &'a Val,
        name: &'a str,
        optional: bool,
        out: &mut Vec<(FlatPart<'a>, bool)>,
        depth: usize,
    ) {
        if depth > MAX_DEPTH {
            return;
        }
        match self.resolve_ref(val, depth) {
            Val::Lit(Value::String(s)) => out.push((FlatPart::Text(s.as_str()), optional)),
            Val::Lit(Value::Null) => {}
            Val::Lit(other) => out.push((FlatPart::OwnedText(other.to_string()), optional)),
            Val::Opt(inner) => self.flatten_url_opt(inner, name, true, out, depth + 1),
            Val::Tpl(parts) => {
                for part in parts {
                    match part {
                        Part::Text(t) => out.push((FlatPart::Text(self.strings.get(*t)), optional)),
                        Part::Dyn(n, v) => {
                            self.flatten_url_opt(v, self.strings.get(*n), optional, out, depth + 1);
                        }
                    }
                }
            }
            other => out.push((FlatPart::Dyn(name, other), optional)),
        }
    }

    /// Splits flattened URL parts into a reusable path template buffer and query fields buffer.
    fn split_url_into<'a>(
        &self,
        parts: &[(FlatPart<'a>, bool)],
        path: &mut String,
        pair: &mut String,
        query: &mut Vec<TempField<'a>>,
    ) -> bool {
        path.clear();
        pair.clear();
        let mut in_query = false;
        let mut done = false;
        // Pending `key=` awaiting its value, and literal text accumulated for the current pair.
        let mut pair_optional = false;
        // Zero-copy slice when the current `key=` came directly from a single `FlatPart::Text` slice.
        let mut borrowed_key: Option<&'a str> = None;
        for (part, optional) in parts {
            if done {
                break;
            }
            match part {
                FlatPart::Text(_) | FlatPart::OwnedText(_) => {
                    let borrowed_src: Option<&'a str> = match part {
                        FlatPart::Text(t) => Some(*t),
                        FlatPart::OwnedText(_) | FlatPart::Dyn(..) => None,
                    };
                    let mut rest = match part {
                        FlatPart::Text(t) => *t,
                        FlatPart::OwnedText(s) => s.as_str(),
                        FlatPart::Dyn(..) => "",
                    };
                    let mut borrowed_rest = borrowed_src;
                    if let Some((before, _)) = rest.split_once('#') {
                        rest = before;
                        borrowed_rest = borrowed_rest.map(|s| s.split_once('#').map_or(s, |(b, _)| b));
                        done = true;
                    }
                    if in_query {
                        // `url.includes("?") ? "&" : "?"` evaluates to `?` even after a query.
                        if let Some(more) = rest.strip_prefix('?') {
                            flush_pair(query, pair, pair_optional);
                            borrowed_key = None;
                            rest = more;
                            borrowed_rest = borrowed_rest.and_then(|s| s.strip_prefix('?'));
                        }
                    } else {
                        match rest.split_once('?') {
                            Some((p, q)) => {
                                path.push_str(p);
                                in_query = true;
                                rest = q;
                                borrowed_rest = borrowed_rest.and_then(|s| s.split_once('?').map(|(_, qb)| qb));
                            }
                            None => {
                                path.push_str(rest);
                                continue;
                            }
                        }
                    }
                    // Fast zero-alloc path when a borrowed text chunk is a simple `key=` with no `&`
                    // and no pending pair accumulated.
                    if let Some(brest) = borrowed_rest
                        && pair.is_empty()
                        && borrowed_key.is_none()
                        && !brest.as_bytes().contains(&b'&')
                        && let Some(key) = brest.strip_suffix('=')
                        && !key.is_empty()
                        && !key.as_bytes().contains(&b'=')
                        && !key.as_bytes().iter().any(|&b| b == b'%' || b == b'+')
                    {
                        pair_optional = *optional;
                        borrowed_key = Some(key);
                        pair.push_str(brest);
                        continue;
                    }
                    borrowed_key = None;
                    let mut pieces = rest.split('&').peekable();
                    while let Some(piece) = pieces.next() {
                        if pair.is_empty() {
                            pair_optional = *optional;
                        }
                        pair.push_str(piece);
                        if pieces.peek().is_some() {
                            flush_pair(query, pair, pair_optional);
                        }
                    }
                }
                FlatPart::Dyn(name, val) if !in_query => {
                    if let Val::Search { .. } = val {
                        continue;
                    }
                    path.push('{');
                    path.push_str(name);
                    path.push('}');
                }
                FlatPart::Dyn(_, val) => {
                    if let Some(bkey) = borrowed_key.take() {
                        let field =
                            self.temp_field(Cow::Borrowed(bkey), val, !pair_optional && !*optional);
                        push_temp_field(query, field);
                        pair.clear();
                        continue;
                    }
                    match (pair.strip_suffix('='), *val) {
                        (Some(key), _) if !key.is_empty() && !key.contains('=') => {
                            let decoded = percent_decode(key).into_owned();
                            let field = self.temp_field(
                                Cow::Owned(decoded),
                                val,
                                !pair_optional && !*optional,
                            );
                            push_temp_field(query, field);
                            pair.clear();
                        }
                        (_, Val::Search { fields, open }) => {
                            for f in fields {
                                let mut field = self.temp_field(
                                    Cow::Borrowed(f.name.as_str()),
                                    &f.val,
                                    !f.optional && !*optional,
                                );
                                // An array handed to URLSearchParams is joined with commas.
                                if let Val::Lit(Value::Array(items)) = &f.val {
                                    field.ty = FieldType::String;
                                    field.constant = Some(Value::String(join_literals(items)));
                                }
                                push_temp_field(query, field);
                            }
                            if *open {
                                push_temp_field(query, unknown_temp_field(Cow::Borrowed(""), false));
                            }
                            pair.clear();
                        }
                        (None, _) if pair.is_empty() => {
                            push_temp_field(query, unknown_temp_field(Cow::Borrowed(""), false));
                        }
                        // Dynamic text inside a value (`ids=a,${b}`): keep the key, drop the literal.
                        _ => {
                            let key = pair.split('=').next().unwrap_or_default().to_string();
                            if !key.is_empty() {
                                push_temp_field(
                                    query,
                                    unknown_temp_field(
                                        Cow::Owned(percent_decode(&key).into_owned()),
                                        !pair_optional,
                                    ),
                                );
                            }
                            pair.clear();
                        }
                    }
                }
            }
        }
        flush_pair(query, pair, pair_optional);
        let looks_like_url = path.starts_with("https://")
            || path.starts_with("http://")
            || (path.starts_with('/') && !path.starts_with("//"));
        looks_like_url && path.len() > 1
    }
}

fn rebase_val(val: &mut Val, offset: usize, str_offset: u32) {
    match val {
        Val::Param(id, _) | Val::Func(id) => *id += offset,
        Val::Md5(v) | Val::Opt(v) => rebase_val(v, offset, str_offset),
        Val::Obj { fields, .. } | Val::Search { fields, .. } | Val::Form { fields, .. } => {
            for f in fields {
                rebase_val(&mut f.val, offset, str_offset);
            }
        }
        Val::Tpl(parts) => {
            for p in parts {
                match p {
                    Part::Text(id) => *id = id.saturating_add(str_offset),
                    Part::Dyn(id, v) => {
                        *id = id.saturating_add(str_offset);
                        rebase_val(v, offset, str_offset);
                    }
                }
            }
        }
        Val::Unknown | Val::Lit(_) | Val::Typed(_) | Val::Module | Val::Ext(_) => {}
    }
}

fn extract_simple_tpl_key(url: &Val, out: &mut Vec<u32>) -> bool {
    out.clear();
    let Val::Tpl(parts) = url else {
        return false;
    };
    for p in parts {
        match p {
            Part::Text(id) if *id < (1u32 << 31) => out.push(*id),
            Part::Dyn(id, Val::Param(_, _)) if *id < (1u32 << 31) => out.push(*id | (1u32 << 31)),
            _ => return false,
        }
    }
    !out.is_empty()
}

enum FlatPart<'a> {
    Text(&'a str),
    OwnedText(String),
    Dyn(&'a str, &'a Val),
}

struct TempField<'a> {
    name: Cow<'a, str>,
    ty: FieldType,
    required: bool,
    constant: Option<Value>,
}

impl TempField<'_> {
    fn into_field_shape(self) -> FieldShape {
        FieldShape {
            name: self.name.into_owned(),
            ty: self.ty,
            required: self.required,
            constant: self.constant,
        }
    }
}

fn flush_pair(query: &mut Vec<TempField<'_>>, pair: &mut String, optional: bool) {
    if let Some((key, value)) = pair.split_once('=')
        && !key.is_empty()
    {
        push_temp_field(
            query,
            TempField {
                name: Cow::Owned(percent_decode(key).into_owned()),
                ty: FieldType::String,
                required: !optional,
                constant: Some(Value::String(percent_decode(value).into_owned())),
            },
        );
    }
    pair.clear();
}

fn unknown_temp_field(name: Cow<'_, str>, required: bool) -> TempField<'_> {
    TempField {
        name,
        ty: FieldType::Unknown,
        required,
        constant: None,
    }
}

fn push_temp_field<'a>(out: &mut Vec<TempField<'a>>, field: TempField<'a>) {
    match out.iter_mut().find(|f| f.name.as_ref() == field.name.as_ref()) {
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

fn merge_temp_fields_drain(
    into: &mut Vec<FieldShape>,
    next: &mut Vec<TempField<'_>>,
    is_base: bool,
) {
    if is_base {
        for f in into.iter_mut() {
            if !next.iter().any(|n| n.name.as_ref() == f.name.as_str()) {
                f.required = false;
            }
        }
    }
    for mut field in next.drain(..) {
        match into.iter_mut().find(|f| f.name.as_str() == field.name.as_ref()) {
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
                into.push(field.into_field_shape());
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

/// Writes the structural key into a reusable buffer.
fn structural_key_into(path: &str, out: &mut String) {
    out.clear();
    if !path.as_bytes().contains(&b'{') {
        out.push_str(path);
        return;
    }
    for (i, seg) in path.split('/').enumerate() {
        if i > 0 {
            out.push('/');
        }
        if seg.starts_with('{') && seg.ends_with('}') {
            out.push_str("{}");
        } else {
            out.push_str(seg);
        }
    }
}

/// Path with every placeholder blanked, so differently named parameters compare equal.
pub fn structural_key(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    structural_key_into(path, &mut out);
    out
}

fn escape_pointer(name: &str) -> Cow<'_, str> {
    if !name.as_bytes().iter().any(|&b| b == b'~' || b == b'/') {
        return Cow::Borrowed(name);
    }
    Cow::Owned(name.replace('~', "~0").replace('/', "~1"))
}

fn percent_decode(raw: &str) -> Cow<'_, str> {
    if !raw.as_bytes().iter().any(|&b| b == b'%' || b == b'+') {
        return Cow::Borrowed(raw);
    }
    Cow::Owned(
        url::form_urlencoded::parse(format!("k={raw}").as_bytes())
            .next()
            .map(|(_, v)| v.into_owned())
            .unwrap_or_default(),
    )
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

fn substitute(val: &Val, id: FnId, args: &[Val], depth: usize, strings: &StrPool) -> Val {
    if depth > MAX_DEPTH {
        return Val::Unknown;
    }
    let subst_fields = |fields: &[Field]| -> Vec<Field> {
        fields
            .iter()
            .map(|f| Field {
                name: f.name.clone(),
                val: substitute(&f.val, id, args, depth + 1, strings),
                optional: f.optional,
            })
            .collect()
    };
    match val {
        Val::Param(owner, idx) if *owner == id => args.get(*idx).cloned().unwrap_or(Val::Lit(Value::Null)),
        Val::Md5(v) => Val::Md5(Box::new(substitute(v, id, args, depth + 1, strings))),
        Val::Opt(v) => Val::Opt(Box::new(substitute(v, id, args, depth + 1, strings))),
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
                    Part::Dyn(n, v) => match substitute(v, id, args, depth + 1, strings) {
                        url @ Val::Lit(_) if i == 0 && is_url_literal(&url, strings) => {
                            Part::Dyn(*n, url)
                        }
                        lit @ Val::Lit(_) => Part::Dyn(*n, typed(&lit)),
                        other => Part::Dyn(*n, other),
                    },
                    text => text.clone(),
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

#[derive(Debug, Clone)]
enum BindingVal<'p, 'a> {
    Eager(Val),
    Lazy(&'p Expression<'a>),
}

#[derive(Debug, Clone)]
struct Binding<'p, 'a> {
    val: BindingVal<'p, 'a>,
    cond_depth: usize,
}

#[derive(Debug)]
enum VarMap<'p, 'a> {
    Small(Vec<(&'a str, Binding<'p, 'a>)>),
    Large(FxHashMap<&'a str, Binding<'p, 'a>>),
}

impl Default for VarMap<'_, '_> {
    fn default() -> Self {
        Self::Small(Vec::new())
    }
}

impl<'p, 'a> VarMap<'p, 'a> {
    fn clear(&mut self) {
        match self {
            Self::Small(v) => v.clear(),
            Self::Large(m) => m.clear(),
        }
    }

    fn get(&self, name: &str) -> Option<&Binding<'p, 'a>> {
        match self {
            Self::Small(v) => v.iter().find(|(k, _)| *k == name).map(|(_, b)| b),
            Self::Large(m) => m.get(name),
        }
    }

    fn get_mut(&mut self, name: &str) -> Option<&mut Binding<'p, 'a>> {
        match self {
            Self::Small(v) => v.iter_mut().find(|(k, _)| *k == name).map(|(_, b)| b),
            Self::Large(m) => m.get_mut(name),
        }
    }

    fn contains_key(&self, name: &str) -> bool {
        match self {
            Self::Small(v) => v.iter().any(|(k, _)| *k == name),
            Self::Large(m) => m.contains_key(name),
        }
    }

    fn insert(&mut self, name: &'a str, binding: Binding<'p, 'a>) -> Option<Binding<'p, 'a>> {
        match self {
            Self::Small(v) => {
                if let Some((_, existing)) = v.iter_mut().find(|(k, _)| *k == name) {
                    return Some(std::mem::replace(existing, binding));
                }
                if v.len() >= 16 {
                    let mut map =
                        FxHashMap::with_capacity_and_hasher(v.len() + 8, crate::js_ast::FxBuildHasher);
                    for (k, b) in v.drain(..) {
                        map.insert(k, b);
                    }
                    map.insert(name, binding);
                    *self = Self::Large(map);
                } else {
                    v.push((name, binding));
                }
                None
            }
            Self::Large(m) => m.insert(name, binding),
        }
    }
}

#[derive(Debug, Default)]
struct Scope<'p, 'a> {
    vars: VarMap<'p, 'a>,
    lazy_count: usize,
    function: Option<FnId>,
    /// `(exported name, local name)` pairs resolved when the scope closes.
    pending_exports: Vec<(Cow<'a, str>, &'a str)>,
}

struct Walker<'p, 'a, 's, 'c> {
    out: &'c mut ShapeCollector,
    ast: Option<&'c mut crate::js_ast::AstEndpointExtractor<'a>>,
    source: &'s str,
    has_md5: bool,
    has_fetch_shadow: bool,
    total_lazy: usize,
    scopes: Vec<Scope<'p, 'a>>,
    scope_pool: Vec<Scope<'p, 'a>>,
    /// Enclosing conditionals within the current function.
    cond_depth: usize,
}

impl<'p, 'a> Walker<'p, 'a, '_, '_> {
    fn lookup_val(&mut self, name: &str, depth: usize, scope_limit: usize) -> Option<Val> {
        let limit = scope_limit.min(self.scopes.len());
        let (idx, binding_val) = self.scopes[..limit]
            .iter()
            .enumerate()
            .rev()
            .find_map(|(i, s)| s.vars.get(name).map(|b| (i, &b.val)))?;
        match binding_val {
            BindingVal::Eager(v) => Some(v.clone()),
            BindingVal::Lazy(expr) => {
                let expr = *expr;
                if depth >= MAX_DEPTH {
                    Some(Val::Unknown)
                } else {
                    Some(self.eval_in(expr, depth + 1, idx + 1))
                }
            }
        }
    }

    fn lookup_fn(&mut self, name: &str) -> Option<FnId> {
        let (idx, binding_val) = self
            .scopes
            .iter()
            .enumerate()
            .rev()
            .find_map(|(i, s)| s.vars.get(name).map(|b| (i, &b.val)))?;
        match binding_val {
            BindingVal::Eager(Val::Func(f)) => Some(*f),
            BindingVal::Eager(_) => None,
            BindingVal::Lazy(expr) => {
                let expr = *expr;
                match self.eval_in(expr, 1, idx + 1) {
                    Val::Func(f) => Some(f),
                    _ => None,
                }
            }
        }
    }

    fn bind(&mut self, name: &'a str, val: Val) {
        if name == "fetch" {
            self.has_fetch_shadow = true;
        }
        if self.total_lazy > 0
            && self
                .scopes
                .last()
                .is_some_and(|s| s.vars.contains_key(name))
        {
            self.force_all_lazy();
        }
        let cond_depth = self.cond_depth;
        if let Some(scope) = self.scopes.last_mut() {
            let prev = scope.vars.insert(
                name,
                Binding {
                    val: BindingVal::Eager(val),
                    cond_depth,
                },
            );
            if matches!(prev, Some(Binding { val: BindingVal::Lazy(_), .. })) {
                scope.lazy_count = scope.lazy_count.saturating_sub(1);
                self.total_lazy = self.total_lazy.saturating_sub(1);
            }
        }
    }

    fn bind_lazy(&mut self, name: &'a str, expr: &'p Expression<'a>) {
        if name == "fetch" {
            self.has_fetch_shadow = true;
        }
        if self
            .scopes
            .last()
            .is_some_and(|s| s.vars.contains_key(name))
        {
            self.force_all_lazy();
            let evaluated = self.eval(expr, 0);
            let cond_depth = self.cond_depth;
            if let Some(scope) = self.scopes.last_mut() {
                let prev = scope.vars.insert(
                    name,
                    Binding {
                        val: BindingVal::Eager(evaluated),
                        cond_depth,
                    },
                );
                if matches!(prev, Some(Binding { val: BindingVal::Lazy(_), .. })) {
                    scope.lazy_count = scope.lazy_count.saturating_sub(1);
                    self.total_lazy = self.total_lazy.saturating_sub(1);
                }
            }
            return;
        }
        let cond_depth = self.cond_depth;
        if let Some(scope) = self.scopes.last_mut() {
            scope.vars.insert(
                name,
                Binding {
                    val: BindingVal::Lazy(expr),
                    cond_depth,
                },
            );
            scope.lazy_count += 1;
            self.total_lazy += 1;
        }
    }

    /// Forces any lazy bindings in all active scopes before a variable reassignment so
    /// sequential evaluation semantics are preserved (`let a = 1; const b = { x: a }; a = 2;`).
    fn force_all_lazy(&mut self) {
        if self.total_lazy == 0 {
            return;
        }
        for idx in 0..self.scopes.len() {
            if self.scopes[idx].lazy_count == 0 {
                continue;
            }
            let lazy_items: Vec<(&'a str, &'p Expression<'a>)> = match &self.scopes[idx].vars {
                VarMap::Small(v) => v
                    .iter()
                    .filter_map(|(k, b)| match b.val {
                        BindingVal::Lazy(e) => Some((*k, e)),
                        BindingVal::Eager(_) => None,
                    })
                    .collect(),
                VarMap::Large(m) => m
                    .iter()
                    .filter_map(|(k, b)| match b.val {
                        BindingVal::Lazy(e) => Some((*k, e)),
                        BindingVal::Eager(_) => None,
                    })
                    .collect(),
            };
            for (k, expr) in lazy_items {
                let evaluated = self.eval_in(expr, 0, idx + 1);
                if let Some(binding) = self.scopes[idx].vars.get_mut(k) {
                    binding.val = BindingVal::Eager(evaluated);
                }
            }
            self.total_lazy = self.total_lazy.saturating_sub(self.scopes[idx].lazy_count);
            self.scopes[idx].lazy_count = 0;
        }
    }

    /// Mutable binding plus whether the mutation happens on a conditional path.
    fn lookup_mut(&mut self, name: &str) -> Option<(&mut Val, bool)> {
        let current = self.scopes.len().checked_sub(1)?;
        let idx = self.scopes.iter().rposition(|s| s.vars.contains_key(name))?;
        let lazy_expr = match &self.scopes[idx].vars.get(name)?.val {
            BindingVal::Lazy(e) => Some(*e),
            BindingVal::Eager(_) => None,
        };
        if let Some(expr) = lazy_expr {
            let evaluated = self.eval_in(expr, 0, idx + 1);
            if let Some(binding) = self.scopes[idx].vars.get_mut(name) {
                binding.val = BindingVal::Eager(evaluated);
            }
            self.scopes[idx].lazy_count = self.scopes[idx].lazy_count.saturating_sub(1);
            self.total_lazy = self.total_lazy.saturating_sub(1);
        }
        let cond_depth = self.cond_depth;
        let binding = self.scopes.get_mut(idx)?.vars.get_mut(name)?;
        // A mutation from a nested callback (`xs.forEach(x => q.append(..))`) may not run.
        let conditional = idx != current || cond_depth > binding.cond_depth;
        match &mut binding.val {
            BindingVal::Eager(v) => Some((v, conditional)),
            BindingVal::Lazy(_) => None,
        }
    }

    fn close_scope(&mut self) {
        let has_exports = self
            .scopes
            .last()
            .is_some_and(|s| !s.pending_exports.is_empty());
        if has_exports {
            let pending = self
                .scopes
                .last_mut()
                .map(|s| std::mem::take(&mut s.pending_exports))
                .unwrap_or_default();
            for (name, local) in pending {
                if !self.out.exports.contains_key(name.as_ref())
                    && let Some(val) = self.lookup_val(local, 0, self.scopes.len())
                {
                    self.out.exports.insert(name.into_owned(), val);
                }
            }
        }
        if let Some(mut popped) = self.scopes.pop() {
            self.total_lazy = self.total_lazy.saturating_sub(popped.lazy_count);
            popped.lazy_count = 0;
            popped.vars.clear();
            popped.function = None;
            popped.pending_exports.clear();
            if self.scope_pool.len() < 16 {
                self.scope_pool.push(popped);
            }
        }
    }

    fn new_function(&mut self, span: oxc_span::Span) -> FnId {
        let is_md5 = if self.has_md5 && (span.end.saturating_sub(span.start) as usize) < 400 {
            let body_source = self.slice(span);
            memchr::memmem::find(body_source.as_bytes(), b"md5").is_some()
                && (body_source.contains("\"md5\"") || body_source.contains("'md5'"))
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
    fn hoist(&mut self, stmts: &'p [Statement<'a>]) {
        for stmt in stmts {
            let func = match stmt {
                Statement::FunctionDeclaration(f) => f,
                Statement::ExportDeclaration(e) => match &e.declaration {
                    Declaration::FunctionDeclaration(f) => f,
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

    fn enter_function(&mut self, id: FnId, params: &'p FormalParameters<'a>) -> usize {
        let mut scope = self.scope_pool.pop().unwrap_or_default();
        scope.function = Some(id);
        self.scopes.push(scope);
        let saved = std::mem::take(&mut self.cond_depth);
        for (idx, param) in params.items.iter().enumerate() {
            if let Some(init) = &param.initializer {
                let default = self.eval(init, 0);
                // A defaulted parameter is optional at the call site.
                let val = match value_type(&default) {
                    FieldType::Unknown => match default {
                        Val::Ext(_) | Val::Search { .. } => Val::Opt(Box::new(default)),
                        _ => Val::Opt(Box::new(Val::Param(id, idx))),
                    },
                    FieldType::Object | FieldType::Array => Val::Opt(Box::new(Val::Param(id, idx))),
                    t => Val::Opt(Box::new(Val::Typed(t))),
                };
                self.bind_pattern(&param.pattern, val);
            } else if let BindingPattern::AssignmentPattern(a) = &param.pattern {
                let default = self.eval(&a.right, 0);
                let val = match value_type(&default) {
                    FieldType::Unknown => match default {
                        Val::Ext(_) | Val::Search { .. } => Val::Opt(Box::new(default)),
                        _ => Val::Opt(Box::new(Val::Param(id, idx))),
                    },
                    FieldType::Object | FieldType::Array => Val::Opt(Box::new(Val::Param(id, idx))),
                    t => Val::Opt(Box::new(Val::Typed(t))),
                };
                self.bind_pattern(&a.left, val);
            } else {
                self.bind_pattern(&param.pattern, Val::Param(id, idx));
            }
        }
        saved
    }

    fn leave_function(&mut self, saved: usize) {
        self.cond_depth = saved;
        self.close_scope();
    }

    fn bind_pattern(&mut self, pattern: &BindingPattern<'a>, val: Val) {
        match pattern {
            BindingPattern::BindingIdentifier(id) => self.bind(id.name.as_str(), val),
            BindingPattern::ObjectPattern(obj) => {
                for prop in &obj.properties {
                    self.bind_pattern(&prop.value, Val::Unknown);
                }
            }
            BindingPattern::ArrayPattern(arr) => {
                for item in &arr.elements {
                    if let Some(pattern) = item.as_binding_pattern() {
                        self.bind_pattern(pattern, Val::Unknown);
                    }
                }
            }
            BindingPattern::AssignmentPattern(a) => self.bind_pattern(&a.left, Val::Unknown),
        }
    }

    fn current_function(&self) -> Option<FnId> {
        self.scopes.iter().rev().find_map(|s| s.function)
    }

    fn record_return(&mut self, val: Val) {
        if let Some(id) = self.current_function() {
            let prev = self.out.functions.get_mut(id).and_then(|info| info.ret.take());
            let merged = match prev {
                Some(prev) => choose(prev, val, &mut self.out.strings),
                None => val,
            };
            if let Some(info) = self.out.functions.get_mut(id) {
                info.ret = Some(merged);
            }
        }
    }

    fn eval(&mut self, expr: &Expression<'_>, depth: usize) -> Val {
        self.eval_in(expr, depth, self.scopes.len())
    }

    fn eval_in(&mut self, expr: &Expression<'_>, depth: usize, scope_limit: usize) -> Val {
        if depth > MAX_DEPTH {
            return Val::Unknown;
        }
        let next = depth + 1;
        match expr {
            Expression::StringLiteral(s) => match s.value.as_str() {
                Some(text) => Val::Lit(json!(text)),
                None => Val::Unknown,
            },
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
            Expression::Identifier(id) => self
                .lookup_val(id.name.as_str(), depth, scope_limit)
                .unwrap_or(Val::Unknown),
            Expression::TemplateLiteral(t) => {
                let mut parts: Vec<Part> = Vec::with_capacity(t.quasis.len() + t.expressions.len());
                for (i, quasi) in t.quasis.iter().enumerate() {
                    let text = quasi
                        .value
                        .cooked
                        .and_then(|c| c.as_str())
                        .unwrap_or_else(|| quasi.value.raw.as_str());
                    if !text.is_empty() {
                        if let Some(Part::Text(prev_id)) = parts.last_mut() {
                            let mut combined = self.out.strings.get(*prev_id).to_string();
                            combined.push_str(text);
                            *prev_id = self.out.strings.intern(&combined);
                        } else {
                            parts.push(Part::Text(self.out.strings.intern(text)));
                        }
                    }
                    if let Some(e) = t.expressions.get(i) {
                        let val = self.eval_in(e, next, scope_limit);
                        match val {
                            Val::Lit(Value::String(s)) => {
                                if let Some(Part::Text(prev_id)) = parts.last_mut() {
                                    let mut combined = self.out.strings.get(*prev_id).to_string();
                                    combined.push_str(&s);
                                    *prev_id = self.out.strings.intern(&combined);
                                } else {
                                    parts.push(Part::Text(self.out.strings.intern(&s)));
                                }
                            }
                            other => {
                                let name_id = self
                                    .out
                                    .strings
                                    .intern(crate::js_ast::extract_placeholder_name_str(e));
                                parts.push(Part::Dyn(name_id, other));
                            }
                        }
                    }
                }
                match parts.as_slice() {
                    [] => Val::Lit(json!("")),
                    [Part::Text(id)] => Val::Lit(Value::String(self.out.strings.get(*id).to_string())),
                    _ => Val::Tpl(parts),
                }
            }
            Expression::ParenthesizedExpression(p) => {
                self.eval_in(&p.expression, next, scope_limit)
            }
            Expression::TSAsExpression(t) => self.eval_in(&t.expression, next, scope_limit),
            Expression::TSSatisfiesExpression(t) => {
                self.eval_in(&t.expression, next, scope_limit)
            }
            Expression::TSNonNullExpression(t) => self.eval_in(&t.expression, next, scope_limit),
            Expression::AwaitExpression(a) => self.eval_in(&a.argument, next, scope_limit),
            Expression::SequenceExpression(s) => s
                .expressions
                .last()
                .map_or(Val::Unknown, |e| self.eval_in(e, next, scope_limit)),
            Expression::ConditionalExpression(c) => {
                let cons = self.eval_in(&c.consequent, next, scope_limit);
                let alt = self.eval_in(&c.alternate, next, scope_limit);
                choose(cons, alt, &mut self.out.strings)
            }
            Expression::LogicalExpression(l) => {
                let right = self.eval_in(&l.right, next, scope_limit);
                if l.operator == oxc_syntax::operator::LogicalOperator::And {
                    // `cond && value`
                    return optional(right);
                }
                let left = self.eval_in(&l.left, next, scope_limit);
                match (&left, &right) {
                    (Val::Unknown, _) => typed(&right),
                    (Val::Param(..) | Val::Opt(_), _) => optional(left),
                    _ => left,
                }
            }
            Expression::UnaryExpression(u) => match u.operator {
                UnaryOperator::UnaryPlus | UnaryOperator::UnaryNegation => {
                    match self.eval_in(&u.argument, next, scope_limit) {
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
                    let left = self.eval_in(&b.left, next, scope_limit);
                    let right = self.eval_in(&b.right, next, scope_limit);
                    if is_stringy(&left) || is_stringy(&right) {
                        let ln = self
                            .out
                            .strings
                            .intern(crate::js_ast::extract_placeholder_name_str(&b.left));
                        let rn = self
                            .out
                            .strings
                            .intern(crate::js_ast::extract_placeholder_name_str(&b.right));
                        concat(left, ln, right, rn, &mut self.out.strings)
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
                let mut fields: Vec<Field> = Vec::with_capacity(o.properties.len());
                let mut open = false;
                for prop in &o.properties {
                    match prop {
                        ObjectPropertyKind::ObjectProperty(p) => match property_key(&p.key) {
                            Some(name) => {
                                let val = self.eval_in(&p.value, next, scope_limit);
                                set_field(&mut fields, name, val, false, &mut self.out.strings);
                            }
                            _ => open = true,
                        },
                        ObjectPropertyKind::MethodProperty(_) => open = true,
                        ObjectPropertyKind::SpreadProperty(s) => {
                            let (val, conditional) =
                                match self.eval_in(&s.argument, next, scope_limit) {
                                    Val::Opt(v) => (*v, true),
                                    v => (v, false),
                                };
                            match val {
                                Val::Obj { fields: inner, open: inner_open } => {
                                    open |= inner_open;
                                    for f in inner {
                                        set_field(
                                            &mut fields,
                                            f.name,
                                            f.val,
                                            f.optional || conditional,
                                            &mut self.out.strings,
                                        );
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
                        other => match other
                            .as_expression()
                            .map(|e| self.eval_in(e, next, scope_limit))
                        {
                            Some(Val::Lit(v)) => items.push(v),
                            _ => return Val::Typed(FieldType::Array),
                        },
                    }
                }
                Val::Lit(Value::Array(items))
            }
            Expression::StaticMemberExpression(m) => {
                self.eval_member(&m.object, m.property.name.as_str(), next, scope_limit)
            }
            Expression::ChainExpression(c) => match &c.expression {
                ChainElement::StaticMemberExpression(m) => {
                    self.eval_member(&m.object, m.property.name.as_str(), next, scope_limit)
                }
                ChainElement::CallExpression(call) => self.eval_call(call, next, scope_limit),
                _ => Val::Unknown,
            },
            Expression::NewExpression(n) => self.eval_new(n, next, scope_limit),
            Expression::CallExpression(c) => self.eval_call(c, next, scope_limit),
            _ => Val::Unknown,
        }
    }

    fn eval_member(
        &mut self,
        object: &Expression<'_>,
        name: &str,
        depth: usize,
        scope_limit: usize,
    ) -> Val {
        match self.eval_in(object, depth, scope_limit) {
            Val::Module => Val::Ext(name.to_string()),
            Val::Obj { fields, .. } => fields
                .into_iter()
                .find(|f| f.name == name)
                .map_or(Val::Unknown, |f| if f.optional { optional(f.val) } else { f.val }),
            _ if name == "length" => Val::Typed(FieldType::Integer),
            _ => Val::Unknown,
        }
    }

    fn eval_new(&mut self, new: &NewExpression<'_>, depth: usize, scope_limit: usize) -> Val {
        let Some(name) = callee_name(&new.callee) else {
            return Val::Unknown;
        };
        let arg = new
            .arguments
            .first()
            .and_then(Argument::as_expression)
            .map(|e| self.eval_in(e, depth, scope_limit));
        match name {
            "FormData" => Val::Form { fields: Vec::new(), open: arg.is_some() },
            "URLSearchParams" => match arg {
                None => Val::Search { fields: Vec::new(), open: false },
                Some(Val::Obj { fields, open } | Val::Search { fields, open }) => {
                    Val::Search { fields, open }
                }
                Some(_) => Val::Search { fields: Vec::new(), open: true },
            },
            _ => Val::Unknown,
        }
    }

    fn eval_call(&mut self, call: &CallExpression<'_>, depth: usize, scope_limit: usize) -> Val {
        let eval_arg0 = |w: &mut Self| {
            call.arguments
                .first()
                .and_then(Argument::as_expression)
                .map_or(Val::Unknown, |e| w.eval_in(e, depth, scope_limit))
        };
        let callee = unwrap_callee(&call.callee);
        if let Expression::StaticMemberExpression(m) = callee {
            let name = m.property.name.as_str();
            let on_global = |global: &str| matches!(&m.object, Expression::Identifier(id) if id.name == global);
            if on_global("JSON") && name == "stringify" {
                return eval_arg0(self);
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
            if matches!(name, "i" | "r" | "n")
                && call.arguments.len() == 1
                && matches!(eval_arg0(self), Val::Lit(Value::Number(_)))
            {
                return Val::Module;
            }
            match name {
                "toString" => {
                    return match self.eval_in(&m.object, depth, scope_limit) {
                        v @ (Val::Search { .. } | Val::Param(..) | Val::Opt(_)) => v,
                        _ => Val::Typed(FieldType::String),
                    };
                }
                "join" | "trim" | "toISOString" | "toLowerCase" | "toUpperCase" | "replace" | "toFixed"
                | "padStart" => return Val::Typed(FieldType::String),
                "getTime" | "valueOf" => return Val::Typed(FieldType::Integer),
                "map" | "filter" | "slice" | "concat" | "flatMap" => return Val::Typed(FieldType::Array),
                "digest" if self.has_md5 && self.slice(call.span).contains("md5") => {
                    return Val::Md5(Box::new(self.md5_input(&m.object, depth, scope_limit)));
                }
                _ => {}
            }
        }
        match self.eval_in(callee, depth, scope_limit) {
            Val::Func(id) => {
                let args: Vec<Val> = call
                    .arguments
                    .iter()
                    .map(|a| {
                        a.as_expression()
                            .map_or(Val::Unknown, |e| self.eval_in(e, depth, scope_limit))
                    })
                    .collect();
                let info = self.out.functions.get(id);
                if info.is_some_and(|f| f.is_md5) {
                    return Val::Md5(Box::new(args.into_iter().next().unwrap_or(Val::Unknown)));
                }
                match info.and_then(|f| f.ret.as_ref()) {
                    Some(ret) => {
                        let sub = substitute(ret, id, &args, 0, &self.out.strings);
                        if is_url_literal(&sub, &self.out.strings) {
                            sub
                        } else {
                            Val::Unknown
                        }
                    }
                    // Unknown helper around a URL (`withToken("/api/x")`): keep the URL.
                    None => args
                        .into_iter()
                        .next()
                        .filter(|v| is_url_literal(v, &self.out.strings))
                        .unwrap_or(Val::Unknown),
                }
            }
            _ => match callee_name(callee) {
                Some("encodeURIComponent" | "encodeURI") => eval_arg0(self),
                Some("String") => Val::Typed(FieldType::String),
                Some("Number" | "parseFloat") => Val::Typed(FieldType::Number),
                Some("parseInt") => Val::Typed(FieldType::Integer),
                Some("Boolean") => Val::Typed(FieldType::Boolean),
                Some("md5" | "MD5") => Val::Md5(Box::new(eval_arg0(self))),
                _ => Val::Unknown,
            },
        }
    }

    /// `createHash("md5").update(x)` -> `x`
    fn md5_input(&mut self, expr: &Expression<'_>, depth: usize, scope_limit: usize) -> Val {
        if let Expression::CallExpression(update) = expr
            && let Some(input) = update.arguments.first().and_then(Argument::as_expression)
        {
            return self.eval_in(input, depth, scope_limit);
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
        let Some(key_owned) = key.value.as_str().map(ToString::to_string) else {
            return false;
        };
        if let Some((target, conditional)) = self.lookup_mut(id.name.as_str())
            && let Val::Form { fields, .. } | Val::Search { fields, .. } = target
        {
            let mut fields_taken = std::mem::take(fields);
            set_field(
                &mut fields_taken,
                key_owned,
                val,
                conditional,
                &mut self.out.strings,
            );
            if let Some((Val::Form { fields, .. } | Val::Search { fields, .. }, _)) =
                self.lookup_mut(id.name.as_str())
            {
                *fields = fields_taken;
            }
            return true;
        }
        false
    }

    fn track_exports(&mut self, call: &CallExpression<'a>) {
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
                    Expression::StringLiteral(s) if name.is_none() => {
                        name = s.value.as_str().map(ToString::to_string);
                    }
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

    fn export_expression(&mut self, exported: String, expr: &Expression<'a>) {
        let local = match expr {
            Expression::Identifier(id) => Some(id.name.as_str()),
            Expression::ArrowFunctionExpression(a) if a.params.items.is_empty() => {
                match a.get_expression() {
                    Some(Expression::Identifier(id)) => Some(id.name.as_str()),
                    _ => None,
                }
            }
            _ => None,
        };
        match local {
            Some(local) => {
                if let Some(scope) = self.scopes.last_mut() {
                    scope.pending_exports.push((Cow::Owned(exported), local));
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

    /// Evaluates only `method` and `body` from a `fetch(url, init)` object literal when possible,
    /// skipping unused properties such as `headers`, `credentials`, `mode`, and `signal`.
    fn eval_fetch_init(
        &mut self,
        expr: &Expression<'_>,
    ) -> (Option<Option<Cow<'static, str>>>, Option<Val>) {
        let mut cur = expr;
        loop {
            match cur {
                Expression::ParenthesizedExpression(p) => cur = &p.expression,
                Expression::TSAsExpression(t) => cur = &t.expression,
                Expression::TSSatisfiesExpression(t) => cur = &t.expression,
                Expression::TSNonNullExpression(t) => cur = &t.expression,
                _ => break,
            }
        }
        if let Expression::ObjectExpression(o) = cur
            && !o
                .properties
                .iter()
                .any(|p| matches!(p, ObjectPropertyKind::SpreadProperty(_)))
        {
            let mut method_val: Option<Option<Cow<'static, str>>> = None;
            let mut body_val = None;
            for prop in &o.properties {
                if let ObjectPropertyKind::ObjectProperty(p) = prop {
                    let key_str = match &p.key {
                        PropertyKey::StaticIdentifier(id) => Some(id.name.as_str()),
                        PropertyKey::StaticStringLiteral(s) => s.value.as_str(),
                        _ => None,
                    };
                    match key_str {
                        Some("method") => {
                            if let Expression::StringLiteral(s) = &p.value {
                                method_val = s.value.as_str().map(|m| Some(intern_http_method(m)));
                            } else {
                                method_val = Some(match self.eval(&p.value, 1) {
                                    Val::Lit(Value::String(m)) => Some(intern_http_method(&m)),
                                    _ => None,
                                });
                            }
                        }
                        Some("body") => body_val = Some(self.eval(&p.value, 1)),
                        _ => {}
                    }
                }
            }
            return (method_val, body_val);
        }
        match self.eval(cur, 0) {
            Val::Obj { fields, .. } => {
                let mut method_val = None;
                let mut body_val = None;
                for f in fields {
                    if f.name == "method" {
                        method_val = Some(match f.val {
                            Val::Lit(Value::String(m)) => Some(intern_http_method(&m)),
                            _ => None,
                        });
                    } else if f.name == "body" {
                        body_val = Some(f.val);
                    }
                }
                (method_val, body_val)
            }
            _ => (None, None),
        }
    }

    fn inspect_call(&mut self, call: &CallExpression<'a>) {
        if self.track_append(call) {
            return;
        }
        self.track_exports(call);
        let callee = unwrap_callee(&call.callee);

        // Fast path for unshadowed global `fetch(url, init?)`: avoids a full scope lookup on every call.
        if !self.has_fetch_shadow
            && let Expression::Identifier(id) = callee
            && id.name == "fetch"
        {
            let Some(first) = call.arguments.first().and_then(Argument::as_expression) else {
                return;
            };
            let second = call.arguments.get(1).and_then(Argument::as_expression);
            let (method_val, body_val) = match second {
                Some(e) => self.eval_fetch_init(e),
                None => (None, None),
            };
            let method = match method_val {
                Some(Some(m)) => m,
                Some(None) => return,
                None => Cow::Borrowed("GET"),
            };
            let url = self.eval(first, 0);
            self.record(method, url, body_val, false);
            return;
        }

        let eval_args = |w: &mut Self| -> Vec<Val> {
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
            let (method_val, body_val) = match second {
                Some(e) => self.eval_fetch_init(e),
                None => (None, None),
            };
            let method = match method_val {
                Some(Some(m)) => m,
                Some(None) => return,
                None => Cow::Borrowed("GET"),
            };
            let url = self.eval(first, 0);
            self.record(method, url, body_val, false);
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
            self.record(Cow::Borrowed(verb), url, body, is_form);
            return;
        }

        // SWR / React Query style hook: `useX("/api/items", getFetcher)`
        if let Some(fetcher) = second.and_then(|e| callee_name(unwrap_callee(e)))
            && let Some(verb) = crate::js_ast::prefixed_http_helper_verb(fetcher)
        {
            let url = self.eval(first, 0);
            self.record(Cow::Borrowed(verb), url, None, false);
        }
    }

    fn record(
        &mut self,
        method: Cow<'static, str>,
        url: Val,
        body: Option<Val>,
        multipart: bool,
    ) {
        // Keep URLs that are literal or that a caller may still supply.
        if !is_url_literal(&url, &self.out.strings) && param_owner(&url).is_none() {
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

    fn walk_program(&mut self, it: &'p Program<'a>) {
        self.out.functions.reserve(it.body.len());
        self.hoist(&it.body);
        self.walk_statements(&it.body);
    }

    fn walk_statements(&mut self, stmts: &'p [Statement<'a>]) {
        for stmt in stmts {
            self.walk_statement(stmt);
        }
    }

    fn walk_function_body(&mut self, it: &'p FunctionBody<'a>) {
        self.hoist(&it.statements);
        self.walk_statements(&it.statements);
    }

    fn walk_function(&mut self, it: &'p Function<'a>) {
        let hoisted = if it.is_declaration() {
            it.id.as_ref().and_then(|id| self.lookup_fn(id.name.as_str()))
        } else {
            None
        };
        let id = match hoisted {
            Some(id) => id,
            None => self.new_function(it.span),
        };
        let saved = self.enter_function(id, &it.params);
        if let Some(body) = &it.body {
            self.walk_function_body(body);
        }
        self.leave_function(saved);
    }

    fn walk_arrow(&mut self, it: &'p ArrowFunctionExpression<'a>, id: FnId) {
        let saved = self.enter_function(id, &it.params);
        if let Some(body) = it.get_function_body() {
            self.walk_function_body(body);
        } else if let Some(expr) = it.get_expression() {
            self.walk_expression(expr);
            let val = self.eval(expr, 0);
            self.record_return(val);
        }
        self.leave_function(saved);
    }

    fn walk_variable_declarator(&mut self, it: &'p VariableDeclarator<'a>, record_ast: bool) {
        if record_ast && let Some(ast) = &mut self.ast {
            ast.record_variable_declarator(it);
        }
        let Some(init) = &it.init else {
            if let BindingPattern::BindingIdentifier(id) = &it.id {
                self.bind(id.name.as_str(), Val::Unknown);
            }
            return;
        };
        if let BindingPattern::BindingIdentifier(name) = &it.id {
            // Bind functions before visiting so recursion and later calls see the same id.
            match init {
                Expression::ArrowFunctionExpression(arrow) => {
                    let id = self.new_function(arrow.span);
                    self.bind(name.name.as_str(), Val::Func(id));
                    self.walk_arrow(arrow, id);
                    return;
                }
                Expression::FunctionExpression(func) => {
                    let id = self.new_function(func.span);
                    self.bind(name.name.as_str(), Val::Func(id));
                    let saved = self.enter_function(id, &func.params);
                    if let Some(body) = &func.body {
                        self.walk_function_body(body);
                    }
                    self.leave_function(saved);
                    return;
                }
                _ => {
                    self.walk_expression(init);
                    self.bind_lazy(name.name.as_str(), init);
                    return;
                }
            }
        }
        self.walk_expression(init);
        self.bind_pattern(&it.id, Val::Unknown);
    }

    fn walk_return_statement(&mut self, it: &'p ReturnStatement<'a>) {
        if let Some(arg) = &it.argument {
            self.walk_expression(arg);
            // Fast path: `return fetch(...)` when `fetch` is not shadowed locally always evaluates to `Val::Unknown`.
            let is_global_fetch_call = matches!(
                arg,
                Expression::CallExpression(c)
                    if matches!(unwrap_callee(&c.callee), Expression::Identifier(id) if id.name == "fetch")
            ) && (!self.has_fetch_shadow || self.lookup_fn("fetch").is_none());
            let val = if is_global_fetch_call {
                Val::Unknown
            } else {
                self.eval(arg, 0)
            };
            self.record_return(val);
        }
    }

    fn walk_if_statement(&mut self, it: &'p IfStatement<'a>) {
        self.walk_expression(&it.test);
        self.cond_depth += 1;
        self.walk_statement(&it.consequent);
        if let Some(alt) = &it.alternate {
            self.walk_statement(alt);
        }
        self.cond_depth -= 1;
    }

    fn walk_logical_expression(&mut self, it: &'p LogicalExpression<'a>) {
        self.walk_expression(&it.left);
        self.cond_depth += 1;
        self.walk_expression(&it.right);
        self.cond_depth -= 1;
    }

    fn walk_conditional_expression(&mut self, it: &'p ConditionalExpression<'a>) {
        self.walk_expression(&it.test);
        self.cond_depth += 1;
        self.walk_expression(&it.consequent);
        self.walk_expression(&it.alternate);
        self.cond_depth -= 1;
    }

    fn walk_assignment_expression(&mut self, it: &'p AssignmentExpression<'a>) {
        self.walk_expression(&it.right);
        match (&it.left, it.operator) {
            (AssignmentTarget::AssignmentTargetIdentifier(id), AssignmentOperator::Addition) => {
                self.force_all_lazy();
                let right = self.eval(&it.right, 0);
                let param_id = self.out.strings.intern("param");
                let left_opt = self
                    .lookup_mut(id.name.as_str())
                    .filter(|(target, _)| is_stringy(target))
                    .map(|(target, conditional)| {
                        (std::mem::replace(target, Val::Unknown), conditional)
                    });
                if let Some((left, conditional)) = left_opt {
                    let right = if conditional { optional(right) } else { right };
                    let combined = concat(left, param_id, right, param_id, &mut self.out.strings);
                    if let Some((target, _)) = self.lookup_mut(id.name.as_str()) {
                        *target = combined;
                    }
                }
            }
            (AssignmentTarget::AssignmentTargetIdentifier(id), AssignmentOperator::Assign) => {
                self.force_all_lazy();
                let right = self.eval(&it.right, 0);
                let prev_opt = self.lookup_mut(id.name.as_str()).map(|(target, conditional)| {
                    (std::mem::replace(target, Val::Unknown), conditional)
                });
                if let Some((previous, conditional)) = prev_opt {
                    let next_val = if conditional {
                        choose(previous, right, &mut self.out.strings)
                    } else {
                        right
                    };
                    if let Some((target, _)) = self.lookup_mut(id.name.as_str()) {
                        *target = next_val;
                    }
                }
            }
            (AssignmentTarget::StaticMemberExpression(m), AssignmentOperator::Assign) => {
                if let Expression::Identifier(id) = &m.object {
                    self.force_all_lazy();
                    let right = self.eval(&it.right, 0);
                    let taken = self.lookup_mut(id.name.as_str()).and_then(|(val, cond)| {
                        if let Val::Obj { fields, .. } = val {
                            Some((std::mem::take(fields), cond))
                        } else {
                            None
                        }
                    });
                    if let Some((mut fields_taken, conditional)) = taken {
                        set_field(
                            &mut fields_taken,
                            m.property.name.to_string(),
                            right,
                            conditional,
                            &mut self.out.strings,
                        );
                        if let Some((Val::Obj { fields, .. }, _)) = self.lookup_mut(id.name.as_str()) {
                            *fields = fields_taken;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn walk_export_declaration(&mut self, it: &'p ExportDeclaration<'a>) {
        self.walk_declaration(&it.declaration);
        let Some(scope) = self.scopes.last_mut() else {
            return;
        };
        match &it.declaration {
            Declaration::FunctionDeclaration(f) => {
                if let Some(id) = &f.id {
                    scope
                        .pending_exports
                        .push((Cow::Borrowed(id.name.as_str()), id.name.as_str()));
                }
            }
            Declaration::VariableDeclaration(v) => {
                for d in &v.declarations {
                    if let BindingPattern::BindingIdentifier(id) = &d.id {
                        scope
                            .pending_exports
                            .push((Cow::Borrowed(id.name.as_str()), id.name.as_str()));
                    }
                }
            }
            _ => {}
        }
    }

    fn walk_export_named_declaration(&mut self, it: &'p ExportNamedDeclaration<'a>) {
        let Some(scope) = self.scopes.last_mut() else {
            return;
        };
        for spec in &it.specifiers {
            if let (ModuleExportName::IdentifierReference(local), exported) =
                (&spec.local, spec.exported.name())
            {
                scope
                    .pending_exports
                    .push((Cow::Borrowed(exported.as_str()), local.name.as_str()));
            }
        }
    }

    fn walk_declaration(&mut self, decl: &'p Declaration<'a>) {
        match decl {
            Declaration::VariableDeclaration(d) => {
                for item in &d.declarations {
                    self.walk_variable_declarator(item, true);
                }
            }
            Declaration::FunctionDeclaration(f) => self.walk_function(f),
            Declaration::ClassDeclaration(c) => self.walk_class_body(&c.body),
            _ => {}
        }
    }

    fn walk_statement(&mut self, stmt: &'p Statement<'a>) {
        match stmt {
            Statement::ExpressionStatement(s) => self.walk_expression(&s.expression),
            Statement::BlockStatement(s) => self.walk_statements(&s.body),
            Statement::ReturnStatement(s) => self.walk_return_statement(s),
            Statement::IfStatement(s) => self.walk_if_statement(s),
            Statement::ForStatement(s) => {
                if let Some(init) = &s.init {
                    match init {
                        ForStatementInit::VariableDeclaration(decl) => {
                            for d in &decl.declarations {
                                self.walk_variable_declarator(d, false);
                            }
                        }
                        other => {
                            if let Some(expr) = other.as_expression() {
                                self.walk_expression(expr);
                            }
                        }
                    }
                }
                if let Some(test) = &s.test {
                    self.walk_expression(test);
                }
                if let Some(update) = &s.update {
                    self.walk_expression(update);
                }
                self.walk_statement(&s.body);
            }
            Statement::ForInStatement(s) => {
                self.walk_expression(&s.right);
                self.walk_statement(&s.body);
            }
            Statement::ForOfStatement(s) => {
                self.walk_expression(&s.right);
                self.walk_statement(&s.body);
            }
            Statement::WhileStatement(s) => {
                self.walk_expression(&s.test);
                self.walk_statement(&s.body);
            }
            Statement::DoWhileStatement(s) => {
                self.walk_statement(&s.body);
                self.walk_expression(&s.test);
            }
            Statement::SwitchStatement(s) => {
                self.walk_expression(&s.discriminant);
                for case in &s.cases {
                    if let Some(test) = &case.test {
                        self.walk_expression(test);
                    }
                    self.walk_statements(&case.consequent);
                }
            }
            Statement::TryStatement(s) => {
                self.walk_statements(&s.block.body);
                if let Some(handler) = &s.handler {
                    self.walk_statements(&handler.body.body);
                }
                if let Some(finalizer) = &s.finalizer {
                    self.walk_statements(&finalizer.body);
                }
            }
            Statement::ThrowStatement(s) => self.walk_expression(&s.argument),
            Statement::LabeledStatement(s) => self.walk_statement(&s.body),
            Statement::WithStatement(s) => {
                self.walk_expression(&s.object);
                self.walk_statement(&s.body);
            }
            Statement::VariableDeclaration(d) => {
                for item in &d.declarations {
                    self.walk_variable_declarator(item, true);
                }
            }
            Statement::FunctionDeclaration(f) => self.walk_function(f),
            Statement::ClassDeclaration(c) => self.walk_class_body(&c.body),
            Statement::ExportDefaultDeclaration(e) => match &e.declaration {
                ExportDefaultDeclarationKind::FunctionDeclaration(f) => self.walk_function(f),
                ExportDefaultDeclarationKind::ClassDeclaration(c) => self.walk_class_body(&c.body),
                other => {
                    if let Some(expr) = other.as_expression() {
                        self.walk_expression(expr);
                    }
                }
            },
            Statement::ExportDeclaration(e) => self.walk_export_declaration(e),
            Statement::ExportNamedDeclaration(e) => self.walk_export_named_declaration(e),
            Statement::ImportDeclaration(it) => {
                for spec in it.specifiers.iter().flatten() {
                    let (local, val) = match spec {
                        oxc_ast::ast::ImportDeclarationSpecifier::ImportSpecifier(s) => {
                            (&s.local, Val::Ext(s.imported.name().to_string()))
                        }
                        oxc_ast::ast::ImportDeclarationSpecifier::ImportNamespaceSpecifier(s) => {
                            (&s.local, Val::Module)
                        }
                        oxc_ast::ast::ImportDeclarationSpecifier::ImportDefaultSpecifier(s) => {
                            (&s.local, Val::Unknown)
                        }
                    };
                    self.bind(local.name.as_str(), val);
                }
            }
            _ => {}
        }
    }

    fn walk_class_body(&mut self, body: &'p ClassBody<'a>) {
        for element in &body.body {
            match element {
                ClassElement::MethodDefinition(m) => self.walk_function(&m.value),
                ClassElement::PropertyDefinition(p) => {
                    if let Some(val) = &p.value {
                        self.walk_expression(val);
                    }
                }
                ClassElement::StaticBlock(b) => self.walk_statements(&b.body),
                ClassElement::AccessorProperty(a) => {
                    if let Some(val) = &a.value {
                        self.walk_expression(val);
                    }
                }
                ClassElement::TSIndexSignature(_) => {}
            }
        }
    }

    fn walk_expression(&mut self, expr: &'p Expression<'a>) {
        match expr {
            Expression::CallExpression(call) => {
                if let Some(ast) = &mut self.ast {
                    ast.inspect_call_expression(call);
                }
                self.inspect_call(call);
                self.walk_expression(&call.callee);
                for arg in &call.arguments {
                    self.walk_argument(arg);
                }
            }
            Expression::NewExpression(n) => {
                if let Some(ast) = &mut self.ast {
                    ast.inspect_new_expression(n);
                }
                self.walk_expression(&n.callee);
                for arg in &n.arguments {
                    self.walk_argument(arg);
                }
            }
            Expression::AwaitExpression(a) => self.walk_expression(&a.argument),
            Expression::ArrowFunctionExpression(f) => {
                let id = self.new_function(f.span);
                self.walk_arrow(f, id);
            }
            Expression::FunctionExpression(f) => self.walk_function(f),
            Expression::AssignmentExpression(a) => self.walk_assignment_expression(a),
            Expression::BinaryExpression(b) => {
                self.walk_expression(&b.left);
                self.walk_expression(&b.right);
            }
            Expression::LogicalExpression(l) => self.walk_logical_expression(l),
            Expression::ConditionalExpression(c) => self.walk_conditional_expression(c),
            Expression::SequenceExpression(s) => {
                for e in &s.expressions {
                    self.walk_expression(e);
                }
            }
            Expression::UnaryExpression(u) => self.walk_expression(&u.argument),
            Expression::ParenthesizedExpression(p) => self.walk_expression(&p.expression),
            Expression::ChainExpression(c) => match &c.expression {
                ChainElement::CallExpression(call) => {
                    if let Some(ast) = &mut self.ast {
                        ast.inspect_call_expression(call);
                    }
                    self.inspect_call(call);
                    self.walk_expression(&call.callee);
                    for arg in &call.arguments {
                        self.walk_argument(arg);
                    }
                }
                ChainElement::StaticMemberExpression(m) => self.walk_expression(&m.object),
                ChainElement::ComputedMemberExpression(m) => {
                    self.walk_expression(&m.object);
                    self.walk_expression(&m.expression);
                }
                ChainElement::PrivateFieldExpression(m) => self.walk_expression(&m.object),
                ChainElement::TSNonNullExpression(t) => self.walk_expression(&t.expression),
            },
            Expression::ArrayExpression(a) => {
                for elem in &a.elements {
                    match elem {
                        ArrayExpressionElement::SpreadElement(s) => {
                            self.walk_expression(&s.argument);
                        }
                        ArrayExpressionElement::Elision(_) => {}
                        other => {
                            if let Some(e) = other.as_expression() {
                                self.walk_expression(e);
                            }
                        }
                    }
                }
            }
            Expression::ObjectExpression(o) => {
                for prop in &o.properties {
                    match prop {
                        ObjectPropertyKind::ObjectProperty(p) => {
                            self.walk_expression(&p.value);
                        }
                        ObjectPropertyKind::MethodProperty(m) => {
                            self.walk_function(&m.value);
                        }
                        ObjectPropertyKind::SpreadProperty(s) => {
                            self.walk_expression(&s.argument);
                        }
                    }
                }
            }
            Expression::StaticMemberExpression(m) => self.walk_expression(&m.object),
            Expression::ComputedMemberExpression(m) => {
                self.walk_expression(&m.object);
                self.walk_expression(&m.expression);
            }
            Expression::TaggedTemplateExpression(t) => {
                self.walk_expression(&t.tag);
                for e in &t.quasi.expressions {
                    self.walk_expression(e);
                }
            }
            Expression::TemplateLiteral(t) => {
                for e in &t.expressions {
                    self.walk_expression(e);
                }
            }
            Expression::ClassExpression(c) => self.walk_class_body(&c.body),
            Expression::YieldExpression(y) => {
                if let Some(arg) = &y.argument {
                    self.walk_expression(arg);
                }
            }
            Expression::TSAsExpression(t) => self.walk_expression(&t.expression),
            Expression::TSSatisfiesExpression(t) => self.walk_expression(&t.expression),
            Expression::TSNonNullExpression(t) => self.walk_expression(&t.expression),
            Expression::TSTypeAssertion(t) => self.walk_expression(&t.expression),
            Expression::TSInstantiationExpression(t) => self.walk_expression(&t.expression),
            Expression::JSXElement(el) => self.walk_jsx_element(el),
            Expression::JSXFragment(fr) => {
                for child in &fr.children {
                    self.walk_jsx_child(child);
                }
            }
            _ => {}
        }
    }

    fn walk_argument(&mut self, arg: &'p Argument<'a>) {
        match arg {
            Argument::SpreadElement(s) => self.walk_expression(&s.argument),
            other => {
                if let Some(expr) = other.as_expression() {
                    self.walk_expression(expr);
                }
            }
        }
    }

    fn walk_jsx_element(&mut self, el: &'p JSXElement<'a>) {
        for attr in &el.opening_element.attributes {
            match attr {
                JSXAttributeItem::Attribute(a) => {
                    if let Some(JSXAttributeValue::ExpressionContainer(container)) = &a.value {
                        self.walk_jsx_expression(&container.expression);
                    }
                }
                JSXAttributeItem::SpreadAttribute(s) => {
                    self.walk_expression(&s.argument);
                }
            }
        }
        for child in &el.children {
            self.walk_jsx_child(child);
        }
    }

    fn walk_jsx_child(&mut self, child: &'p JSXChild<'a>) {
        match child {
            JSXChild::Element(el) => self.walk_jsx_element(el),
            JSXChild::Fragment(fr) => {
                for nested in &fr.children {
                    self.walk_jsx_child(nested);
                }
            }
            JSXChild::ExpressionContainer(container) => {
                self.walk_jsx_expression(&container.expression);
            }
            JSXChild::Spread(s) => self.walk_expression(&s.expression),
            JSXChild::Text(_) => {}
        }
    }

    fn walk_jsx_expression(&mut self, expr: &'p JSXExpression<'a>) {
        if let Some(inner) = expr.as_expression() {
            self.walk_expression(inner);
        }
    }
}

fn intern_http_method(raw: &str) -> Cow<'static, str> {
    if raw.eq_ignore_ascii_case("GET") {
        Cow::Borrowed("GET")
    } else if raw.eq_ignore_ascii_case("POST") {
        Cow::Borrowed("POST")
    } else if raw.eq_ignore_ascii_case("PUT") {
        Cow::Borrowed("PUT")
    } else if raw.eq_ignore_ascii_case("PATCH") {
        Cow::Borrowed("PATCH")
    } else if raw.eq_ignore_ascii_case("DELETE") {
        Cow::Borrowed("DELETE")
    } else if raw.eq_ignore_ascii_case("HEAD") {
        Cow::Borrowed("HEAD")
    } else if raw.eq_ignore_ascii_case("OPTIONS") {
        Cow::Borrowed("OPTIONS")
    } else {
        Cow::Owned(raw.to_ascii_uppercase())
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
fn choose(a: Val, b: Val, strings: &mut StrPool) -> Val {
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
                        existing.val = choose(previous, f.val, strings);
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
            let param_id = strings.intern("param");
            Val::Tpl(
                parts
                    .into_iter()
                    .enumerate()
                    .map(|(i, part)| match part {
                        part if i == 0 => part,
                        Part::Text(t) => {
                            let s = strings.get(t).to_string();
                            Part::Dyn(param_id, optional(Val::Lit(Value::String(s))))
                        }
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

fn is_url_literal(val: &Val, strings: &StrPool) -> bool {
    let is_url = |s: &str| {
        (s.starts_with('/') && !s.starts_with("//")) || s.starts_with("https://") || s.starts_with("http://")
    };
    match val {
        Val::Lit(Value::String(s)) => is_url(s),
        Val::Tpl(parts) => match parts.first() {
            Some(Part::Text(t)) => is_url(strings.get(*t)),
            Some(Part::Dyn(_, v)) => is_url_literal(v, strings),
            None => false,
        },
        Val::Opt(v) => is_url_literal(v, strings),
        _ => false,
    }
}

fn concat(
    left: Val,
    left_name: StrId,
    right: Val,
    right_name: StrId,
    strings: &mut StrPool,
) -> Val {
    let mut parts = Vec::new();
    for (val, name) in [(left, left_name), (right, right_name)] {
        match val {
            Val::Tpl(inner) => parts.extend(inner),
            Val::Lit(Value::String(s)) => parts.push(Part::Text(strings.intern(&s))),
            other => parts.push(Part::Dyn(name, other)),
        }
    }
    simplify_template(parts, strings)
}

fn simplify_template(parts: Vec<Part>, strings: &mut StrPool) -> Val {
    let mut out: Vec<Part> = Vec::with_capacity(parts.len());
    for part in parts {
        let part = match part {
            Part::Dyn(_, Val::Lit(Value::String(s))) => Part::Text(strings.intern(&s)),
            other => other,
        };
        match (out.last_mut(), part) {
            (Some(Part::Text(prev_id)), Part::Text(next_id)) => {
                let mut combined = strings.get(*prev_id).to_string();
                combined.push_str(strings.get(next_id));
                *prev_id = strings.intern(&combined);
            }
            (_, part) => out.push(part),
        }
    }
    match out.as_slice() {
        [] => Val::Lit(json!("")),
        [Part::Text(id)] => Val::Lit(Value::String(strings.get(*id).to_string())),
        _ => Val::Tpl(out),
    }
}

fn set_field(
    fields: &mut Vec<Field>,
    name: String,
    val: Val,
    optional: bool,
    strings: &mut StrPool,
) {
    match fields.iter_mut().find(|f| f.name == name) {
        Some(existing) => {
            existing.val = if optional {
                let previous = std::mem::replace(&mut existing.val, Val::Unknown);
                choose(previous, val, strings)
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
        PropertyKey::StaticStringLiteral(s) => s.value.as_str().map(ToString::to_string),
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

    #[test]
    fn lazy_binding_lexical_scope_redeclaration_and_fetch_alias() {
        // 1. Outer lazy binding must resolve in its defining scope, not be shadowed by inner param.
        let lexical = r#"
            const base = "/api/v1";
            const itemsUrl = base + "/items";
            async function loadItems(base) {
                return await fetch(itemsUrl);
            }
        "#;
        let s1 = shapes(&[lexical]);
        assert!(
            s1.contains_key("GET /api/v1/items"),
            "outer lazy binding was shadowed by inner param: {:?}",
            s1.keys().collect::<Vec<_>>()
        );

        // 2. Same-scope redeclaration forces prior lazy bindings and avoids self-reference loops.
        let redecl = r#"
            var p = "/api";
            var q = p + "/first";
            var p = p + "/second";
            async function run() {
                await fetch(q);
                await fetch(p);
            }
        "#;
        let s2 = shapes(&[redecl]);
        assert!(
            s2.contains_key("GET /api/first") && s2.contains_key("GET /api/second"),
            "redeclaration broke lazy bindings: {:?}",
            s2.keys().collect::<Vec<_>>()
        );

        // 3. Lazy alias `const fetch = customFetch;` must be seen by lookup_fn in walk_return_statement.
        let aliased = r#"
            function customFetch(u) { return u; }
            const fetch = customFetch;
            function buildUrl() { return fetch("/api/v1/aliased"); }
            async function callIt() { return await globalThis.fetch(buildUrl()); }
        "#;
        let s3 = shapes(&[aliased]);
        assert!(
            s3.contains_key("GET /api/v1/aliased"),
            "lazy fetch alias was ignored by lookup_fn: {:?}",
            s3.keys().collect::<Vec<_>>()
        );
    }
}
