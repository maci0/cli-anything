//! Real `oxc_parser` JS/TS/JSX/TSX AST route and API endpoint extractor.

use cli_anything_evidence::{ErrorKind, ToolError};
use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, ArrayExpressionElement, BinaryOperator, BindingPatternKind, CallExpression,
    ChainElement, ClassBody, ClassElement, Declaration, ExportDefaultDeclarationKind, Expression,
    FunctionBody, JSXAttributeItem, JSXAttributeValue, JSXChild, JSXElement, JSXExpression,
    NewExpression, ObjectPropertyKind, PropertyKey, Statement, TemplateLiteral,
    VariableDeclaration,
};
use oxc_parser::Parser;
use oxc_span::SourceType;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

/// A statically extracted HTTP/tRPC endpoint call site from a JS/TS/JSX/TSX AST.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsEndpointCandidate {
    pub method: String,
    pub path: String,
    pub call_site: String,
}

/// A statically extracted GraphQL operation (`query` or `mutation`) from a JS/TS bundle.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct JsGraphqlOperation {
    pub kind: String,
    pub name: String,
}

/// Parses JS/TS/JSX/TSX source once (retrying as classic script if module parse panics)
/// and invokes `f` with the parsed `Program` so multiple AST passes share one parse.
pub(crate) fn with_parsed_js_program<R>(
    source: &str,
    filename: &str,
    f: impl FnOnce(&oxc_ast::ast::Program<'_>) -> R,
) -> Result<R, ToolError> {
    let allocator = Allocator::default();
    let base_type = SourceType::from_path(filename).unwrap_or_else(|_| SourceType::tsx());
    let primary_type = base_type.with_module(true);
    let parsed = Parser::new(&allocator, source, primary_type).parse();

    if !parsed.panicked {
        return Ok(f(&parsed.program));
    }

    // Retry as non-module classic script (handles legacy IIFE bundles with `with` statements, etc.).
    let fallback_allocator = Allocator::default();
    let fallback_type = base_type.with_module(false);
    let fallback_parsed = Parser::new(&fallback_allocator, source, fallback_type).parse();
    if fallback_parsed.panicked {
        let first_err = parsed
            .errors
            .first()
            .map(ToString::to_string)
            .unwrap_or_else(|| "unrecoverable syntax error".to_string());
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("failed to parse JS/TS source '{filename}': {first_err}"),
        ));
    }

    Ok(f(&fallback_parsed.program))
}

pub(crate) fn extract_js_ast_endpoints_from_program(
    program: &oxc_ast::ast::Program<'_>,
) -> Vec<JsEndpointCandidate> {
    let mut extractor = AstEndpointExtractor::default();
    extractor.walk_statements(&program.body);
    extractor.candidates
}

/// Parses JavaScript, TypeScript, JSX, or TSX source into an `oxc` AST and recursively extracts
/// `fetch`, `XMLHttpRequest.open`, `axios`, `ky`, and tRPC endpoint candidates.
pub fn extract_js_ast_endpoints(
    source: &str,
    filename: &str,
) -> Result<Vec<JsEndpointCandidate>, ToolError> {
    with_parsed_js_program(source, filename, extract_js_ast_endpoints_from_program)
}

#[derive(Default)]
struct AstEndpointExtractor {
    candidates: Vec<JsEndpointCandidate>,
    seen: BTreeSet<(String, String, String)>,
    /// Deterministic map of statically known URL/path string constants (`const API_BASE = "/api/v2"`).
    string_consts: BTreeMap<String, String>,
    /// Deterministic map of HTTP client instances created with a `baseURL` or `prefixUrl`.
    client_base_urls: BTreeMap<String, String>,
}

impl AstEndpointExtractor {
    fn record(&mut self, method: String, path: String, call_site: String) {
        let normalized_method = method.trim().to_ascii_uppercase();
        let normalized_path = normalize_extracted_path(&path);
        if normalized_path.is_empty() {
            return;
        }
        let key = (
            normalized_method.clone(),
            normalized_path.clone(),
            call_site.clone(),
        );
        if self.seen.insert(key) {
            self.candidates.push(JsEndpointCandidate {
                method: normalized_method,
                path: normalized_path,
                call_site,
            });
        }
    }

    fn walk_variable_declaration(&mut self, decl: &VariableDeclaration<'_>) {
        for item in &decl.declarations {
            if let Some(init) = &item.init {
                if let BindingPatternKind::BindingIdentifier(ident) = &item.id.kind {
                    let var_name = ident.name.as_str().to_string();
                    if let Some(val) = extract_url_or_path_expr(init, &self.string_consts) {
                        let trimmed = val.trim();
                        if trimmed.len() <= 256
                            && looks_like_url_or_path(trimmed)
                            && !trimmed.contains('{')
                        {
                            self.string_consts.insert(var_name.clone(), trimmed.to_string());
                        }
                    } else if let Some(base_url) =
                        extract_client_create_base_url(init, &self.string_consts)
                    {
                        self.client_base_urls.insert(var_name, base_url);
                    }
                }
                self.walk_expression(init);
            }
        }
    }

    fn walk_statements(&mut self, stmts: &[Statement<'_>]) {
        for stmt in stmts {
            self.walk_statement(stmt);
        }
    }

    fn walk_statement(&mut self, stmt: &Statement<'_>) {
        match stmt {
            Statement::ExpressionStatement(s) => self.walk_expression(&s.expression),
            Statement::BlockStatement(s) => self.walk_statements(&s.body),
            Statement::ReturnStatement(s) => {
                if let Some(arg) = &s.argument {
                    self.walk_expression(arg);
                }
            }
            Statement::IfStatement(s) => {
                self.walk_expression(&s.test);
                self.walk_statement(&s.consequent);
                if let Some(alt) = &s.alternate {
                    self.walk_statement(alt);
                }
            }
            Statement::ForStatement(s) => {
                if let Some(init) = &s.init {
                    match init {
                        oxc_ast::ast::ForStatementInit::VariableDeclaration(decl) => {
                            for d in &decl.declarations {
                                if let Some(expr) = &d.init {
                                    self.walk_expression(expr);
                                }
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
            Statement::VariableDeclaration(d) => self.walk_variable_declaration(d),
            Statement::FunctionDeclaration(f) => {
                if let Some(body) = &f.body {
                    self.walk_function_body(body);
                }
            }
            Statement::ClassDeclaration(c) => {
                self.walk_class_body(&c.body);
            }
            Statement::ExportDefaultDeclaration(e) => match &e.declaration {
                ExportDefaultDeclarationKind::FunctionDeclaration(f) => {
                    if let Some(body) = &f.body {
                        self.walk_function_body(body);
                    }
                }
                ExportDefaultDeclarationKind::ClassDeclaration(c) => {
                    self.walk_class_body(&c.body);
                }
                other => {
                    if let Some(expr) = other.as_expression() {
                        self.walk_expression(expr);
                    }
                }
            },
            Statement::ExportNamedDeclaration(e) => {
                if let Some(decl) = &e.declaration {
                    self.walk_declaration(decl);
                }
            }
            _ => {}
        }
    }

    fn walk_declaration(&mut self, decl: &Declaration<'_>) {
        match decl {
            Declaration::VariableDeclaration(d) => self.walk_variable_declaration(d),
            Declaration::FunctionDeclaration(f) => {
                if let Some(body) = &f.body {
                    self.walk_function_body(body);
                }
            }
            Declaration::ClassDeclaration(c) => {
                self.walk_class_body(&c.body);
            }
            _ => {}
        }
    }

    fn walk_function_body(&mut self, body: &FunctionBody<'_>) {
        self.walk_statements(&body.statements);
    }

    fn walk_class_body(&mut self, body: &ClassBody<'_>) {
        for element in &body.body {
            match element {
                ClassElement::MethodDefinition(m) => {
                    if let Some(fn_body) = &m.value.body {
                        self.walk_function_body(fn_body);
                    }
                }
                ClassElement::PropertyDefinition(p) => {
                    if let Some(val) = &p.value {
                        self.walk_expression(val);
                    }
                }
                ClassElement::StaticBlock(b) => {
                    self.walk_statements(&b.body);
                }
                ClassElement::AccessorProperty(a) => {
                    if let Some(val) = &a.value {
                        self.walk_expression(val);
                    }
                }
                ClassElement::TSIndexSignature(_) => {}
            }
        }
    }

    fn walk_expression(&mut self, expr: &Expression<'_>) {
        match expr {
            Expression::CallExpression(call) => {
                self.inspect_call_expression(call);
                self.walk_expression(&call.callee);
                for arg in &call.arguments {
                    self.walk_argument(arg);
                }
            }
            Expression::NewExpression(n) => {
                self.inspect_new_expression(n);
                self.walk_expression(&n.callee);
                for arg in &n.arguments {
                    self.walk_argument(arg);
                }
            }
            Expression::AwaitExpression(a) => self.walk_expression(&a.argument),
            Expression::ArrowFunctionExpression(f) => self.walk_function_body(&f.body),
            Expression::FunctionExpression(f) => {
                if let Some(body) = &f.body {
                    self.walk_function_body(body);
                }
            }
            Expression::AssignmentExpression(a) => self.walk_expression(&a.right),
            Expression::BinaryExpression(b) => {
                self.walk_expression(&b.left);
                self.walk_expression(&b.right);
            }
            Expression::LogicalExpression(l) => {
                self.walk_expression(&l.left);
                self.walk_expression(&l.right);
            }
            Expression::ConditionalExpression(c) => {
                self.walk_expression(&c.test);
                self.walk_expression(&c.consequent);
                self.walk_expression(&c.alternate);
            }
            Expression::SequenceExpression(s) => {
                for e in &s.expressions {
                    self.walk_expression(e);
                }
            }
            Expression::UnaryExpression(u) => self.walk_expression(&u.argument),
            Expression::ParenthesizedExpression(p) => self.walk_expression(&p.expression),
            Expression::ChainExpression(c) => match &c.expression {
                ChainElement::CallExpression(call) => {
                    self.inspect_call_expression(call);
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

    fn walk_argument(&mut self, arg: &Argument<'_>) {
        match arg {
            Argument::SpreadElement(s) => self.walk_expression(&s.argument),
            other => {
                if let Some(expr) = other.as_expression() {
                    self.walk_expression(expr);
                }
            }
        }
    }

    fn walk_jsx_element(&mut self, el: &JSXElement<'_>) {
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

    fn walk_jsx_child(&mut self, child: &JSXChild<'_>) {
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

    fn walk_jsx_expression(&mut self, expr: &JSXExpression<'_>) {
        if let Some(inner) = expr.as_expression() {
            self.walk_expression(inner);
        }
    }

    fn inspect_new_expression(&mut self, new_expr: &NewExpression<'_>) {
        let Some(chain) = flatten_member_chain(&new_expr.callee) else {
            return;
        };
        let Some(last) = chain.last().copied() else {
            return;
        };
        let method = match last {
            "WebSocket" => "WS",
            "EventSource" => "SSE",
            _ => return,
        };
        if let Some(first_arg) = new_expr.arguments.first().and_then(Argument::as_expression)
            && let Some(path) = extract_url_or_path_expr(first_arg, &self.string_consts)
        {
            let trimmed = path.trim();
            if looks_like_url_or_path(trimmed) {
                self.record(method.to_string(), path, format!("new {}", chain.join(".")));
            }
        }
    }

    fn inspect_call_expression(&mut self, call: &CallExpression<'_>) {
        let Some(chain) = flatten_member_chain(&call.callee) else {
            return;
        };

        // 0. RxJS `webSocket(url)` / `webSocket({ url: ... })` (e.g. Angular apps like mempool.space)
        if chain.last() == Some(&"webSocket") {
            if let Some(first_arg) = call.arguments.first().and_then(Argument::as_expression) {
                let url_opt = extract_url_or_path_expr(first_arg, &self.string_consts)
                    .or_else(|| extract_object_string_prop(first_arg, "url", &self.string_consts));
                if let Some(path) = url_opt {
                    let trimmed = path.trim();
                    if looks_like_url_or_path(trimmed) {
                        self.record("WS".to_string(), path, chain.join("."));
                    }
                }
            }
            return;
        }

        // 1. fetch(url, init?), window.fetch, globalThis.fetch, or member *.fetch(url, init?)
        let is_global_fetch = chain.as_slice() == ["fetch"]
            || chain.as_slice() == ["window", "fetch"]
            || chain.as_slice() == ["globalThis", "fetch"];
        let is_member_fetch = !is_global_fetch && chain.last() == Some(&"fetch");
        if is_global_fetch || is_member_fetch {
            if let Some(first_arg) = call.arguments.first().and_then(Argument::as_expression)
                && let Some(path) = extract_url_or_path_expr(first_arg, &self.string_consts)
            {
                let trimmed = path.trim();
                if is_global_fetch || looks_like_url_or_path(trimmed) {
                    let method = call
                        .arguments
                        .get(1)
                        .and_then(Argument::as_expression)
                        .and_then(|e| extract_object_string_prop(e, "method", &self.string_consts))
                        .unwrap_or_else(|| "GET".to_string());
                    self.record(method, path, chain.join("."));
                }
            }
            return;
        }

        // 1a. Nuxt 3 / ofetch calls: `$fetch`, `$fetch.raw`, `$fetch.native`, `ofetch`, `ofetch.raw`,
        //     `ofetch.native`, `useFetch`, `useLazyFetch`, `useAsyncData`, `useLazyAsyncData`.
        let is_nuxt_fetch = matches!(
            chain.last().copied(),
            Some("$fetch" | "ofetch" | "useFetch" | "useLazyFetch")
        ) || (chain.len() >= 2
            && matches!(chain[chain.len() - 2], "$fetch" | "ofetch")
            && matches!(chain.last().copied(), Some("raw" | "native")));
        if is_nuxt_fetch {
            if let Some(first_arg) = call.arguments.first().and_then(Argument::as_expression)
                && let Some(path) = extract_nuxt_url_arg(first_arg, &self.string_consts)
            {
                let trimmed = path.trim();
                if looks_like_url_or_path(trimmed) {
                    let method = call
                        .arguments
                        .get(1)
                        .and_then(Argument::as_expression)
                        .and_then(|e| extract_object_string_prop(e, "method", &self.string_consts))
                        .unwrap_or_else(|| "GET".to_string());
                    self.record(method, path, chain.join("."));
                }
            }
            return;
        }

        if matches!(
            chain.last().copied(),
            Some("useAsyncData" | "useLazyAsyncData")
        ) {
            if let Some(first_arg) = call.arguments.first().and_then(Argument::as_expression)
                && let Some(path) = extract_url_or_path_expr(first_arg, &self.string_consts)
            {
                let trimmed = path.trim();
                if looks_like_url_or_path(trimmed) {
                    let method = call
                        .arguments
                        .get(2)
                        .or_else(|| call.arguments.get(1))
                        .and_then(Argument::as_expression)
                        .and_then(|e| extract_object_string_prop(e, "method", &self.string_consts))
                        .unwrap_or_else(|| "GET".to_string());
                    self.record(method, path, chain.join("."));
                }
            }
            return;
        }

        // 1b. XMLHttpRequest: xhr.open("GET", "/api/...")
        if chain.len() >= 2
            && chain.last() == Some(&"open")
            && let Some(method_expr) = call.arguments.first().and_then(Argument::as_expression)
            && let Some(url_expr) = call.arguments.get(1).and_then(Argument::as_expression)
            && let Some(method_raw) = extract_url_or_path_expr(method_expr, &self.string_consts)
            && let Some(path) = extract_url_or_path_expr(url_expr, &self.string_consts)
        {
            let verb = method_raw.trim().to_ascii_uppercase();
            if matches!(
                verb.as_str(),
                "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
            ) {
                self.record(verb, path, chain.join("."));
                return;
            }
        }

        // 2. axios({ url, method }) or configured client({ url, method }) / client(url, opts?)
        if chain.len() == 1
            && (chain[0] == "axios" || self.client_base_urls.contains_key(chain[0]))
        {
            if let Some(first_arg) = call.arguments.first().and_then(Argument::as_expression) {
                if let Some(raw_path) =
                    extract_object_string_prop(first_arg, "url", &self.string_consts)
                {
                    let path = match self.client_base_urls.get(chain[0]) {
                        Some(base) => join_base_and_path(base, &raw_path),
                        None => raw_path,
                    };
                    let method =
                        extract_object_string_prop(first_arg, "method", &self.string_consts)
                            .unwrap_or_else(|| "GET".to_string());
                    self.record(method, path, chain[0].to_string());
                } else if let Some(base) = self.client_base_urls.get(chain[0])
                    && let Some(raw_path) = extract_url_or_path_expr(first_arg, &self.string_consts)
                {
                    let trimmed = raw_path.trim();
                    if looks_like_url_or_path(trimmed) {
                        let path = join_base_and_path(base, trimmed);
                        let method = call
                            .arguments
                            .get(1)
                            .and_then(Argument::as_expression)
                            .and_then(|e| {
                                extract_object_string_prop(e, "method", &self.string_consts)
                            })
                            .unwrap_or_else(|| "GET".to_string());
                        self.record(method, path, chain[0].to_string());
                    }
                }
            }
            return;
        }

        // 3. HTTP client verb calls:
        //    - axios/ky/baseURL-client `.get/post/put/patch/delete/head/options(...)`
        //    - Any minified/custom receiver `.get/post/put/patch/delete(...)` when arg0 looks like a URL/path
        //    - Verb-prefixed HTTP helpers like `(0, o.postEndpoint)("/api/...")`, `getCachedEndpoint(...)`,
        //      `patchEndpoint(...)`, `deleteEndpoint(...)` when arg0 looks like a URL/path.
        if let Some(terminal) = chain.last().copied() {
            let client_opt = if chain.len() >= 2 {
                Some(chain[chain.len() - 2])
            } else {
                None
            };
            let known_base = client_opt.and_then(|c| self.client_base_urls.get(c));
            let is_known_client =
                matches!(client_opt, Some("axios" | "ky")) || known_base.is_some();

            let verb_opt = if client_opt.is_some() {
                exact_http_verb(terminal).or_else(|| prefixed_http_helper_verb(terminal))
            } else {
                prefixed_http_helper_verb(terminal)
            };

            if let Some(http_verb) = verb_opt
                && let Some(first_arg) = call.arguments.first().and_then(Argument::as_expression)
                && let Some(raw_path) = extract_url_or_path_expr(first_arg, &self.string_consts)
            {
                let trimmed = raw_path.trim();
                if is_known_client || looks_like_url_or_path(trimmed) {
                    let resolved_path = match known_base {
                        Some(base) => join_base_and_path(base, trimmed),
                        None => raw_path,
                    };
                    self.record(http_verb.to_string(), resolved_path, chain.join("."));
                    return;
                }
            }
        }

        // 4. tRPC chains: trpc.<router>...<proc>.query / mutate / useQuery / useMutation / subscribe
        if chain.len() >= 3 && chain[0] == "trpc" {
            let terminal = chain[chain.len() - 1];
            let method = match terminal {
                "query" | "useQuery" | "subscribe" | "useSubscription" => Some("GET"),
                "mutate" | "useMutation" => Some("POST"),
                _ => None,
            };
            if let Some(http_method) = method {
                let procedure = chain[1..chain.len() - 1].join(".");
                if !procedure.is_empty() {
                    self.record(
                        http_method.to_string(),
                        format!("/trpc/{procedure}"),
                        chain.join("."),
                    );
                }
            }
        }
    }
}

fn extract_nuxt_url_arg(
    expr: &Expression<'_>,
    consts: &BTreeMap<String, String>,
) -> Option<String> {
    if let Some(direct) = extract_url_or_path_expr(expr, consts) {
        return Some(direct);
    }
    // Support reactive getter form: `useFetch(() => `/api/items/${id}`, { method: 'POST' })`
    if let Expression::ArrowFunctionExpression(arrow) = expr {
        if arrow.expression
            && let Some(Statement::ExpressionStatement(stmt)) = arrow.body.statements.first()
        {
            return extract_url_or_path_expr(&stmt.expression, consts);
        }
        if let Some(Statement::ReturnStatement(ret)) = arrow.body.statements.first()
            && let Some(arg) = &ret.argument
        {
            return extract_url_or_path_expr(arg, consts);
        }
    }
    None
}

pub(crate) fn exact_http_verb(name: &str) -> Option<&'static str> {
    match name {
        "get" => Some("GET"),
        "post" => Some("POST"),
        "put" => Some("PUT"),
        "patch" => Some("PATCH"),
        "delete" | "del" => Some("DELETE"),
        "head" => Some("HEAD"),
        "options" => Some("OPTIONS"),
        _ => None,
    }
}

pub(crate) fn prefixed_http_helper_verb(name: &str) -> Option<&'static str> {
    for (prefix, verb) in [
        ("get", "GET"),
        ("post", "POST"),
        ("put", "PUT"),
        ("patch", "PATCH"),
        ("delete", "DELETE"),
    ] {
        if let Some(rest) = name.strip_prefix(prefix)
            && let Some(first_ch) = rest.chars().next()
            && (first_ch.is_ascii_uppercase() || first_ch == '_')
        {
            return Some(verb);
        }
    }
    None
}

fn looks_like_url_or_path(raw: &str) -> bool {
    raw.starts_with('/')
        || raw.starts_with("http://")
        || raw.starts_with("https://")
        || raw.starts_with("ws://")
        || raw.starts_with("wss://")
}

fn join_base_and_path(base: &str, path: &str) -> String {
    let trimmed_path = path.trim();
    if trimmed_path.starts_with("http://")
        || trimmed_path.starts_with("https://")
        || trimmed_path.starts_with("ws://")
        || trimmed_path.starts_with("wss://")
    {
        return trimmed_path.to_string();
    }
    let clean_base = base.trim().trim_end_matches('/');
    let clean_path = trimmed_path.trim_start_matches('/');
    if clean_base.is_empty() {
        format!("/{clean_path}")
    } else if clean_path.is_empty() {
        clean_base.to_string()
    } else {
        format!("{clean_base}/{clean_path}")
    }
}

fn extract_client_create_base_url(
    expr: &Expression<'_>,
    consts: &BTreeMap<String, String>,
) -> Option<String> {
    match expr {
        Expression::CallExpression(call) => {
            let chain = flatten_member_chain(&call.callee)?;
            if matches!(chain.last().copied(), Some("create" | "extend"))
                && let Some(first_arg) = call.arguments.first().and_then(Argument::as_expression)
            {
                let base = extract_object_string_prop(first_arg, "baseURL", consts)
                    .or_else(|| extract_object_string_prop(first_arg, "baseUrl", consts))
                    .or_else(|| extract_object_string_prop(first_arg, "prefixUrl", consts))?;
                let trimmed = base.trim();
                if looks_like_url_or_path(trimmed) {
                    return Some(trimmed.to_string());
                }
            }
            None
        }
        Expression::ParenthesizedExpression(p) => {
            extract_client_create_base_url(&p.expression, consts)
        }
        Expression::TSAsExpression(t) => extract_client_create_base_url(&t.expression, consts),
        Expression::TSSatisfiesExpression(t) => {
            extract_client_create_base_url(&t.expression, consts)
        }
        Expression::TSNonNullExpression(t) => extract_client_create_base_url(&t.expression, consts),
        _ => None,
    }
}

fn flatten_member_chain<'a>(expr: &'a Expression<'a>) -> Option<Vec<&'a str>> {
    match expr {
        Expression::Identifier(id) => Some(vec![id.name.as_str()]),
        Expression::ThisExpression(_) => Some(vec!["this"]),
        Expression::StaticMemberExpression(m) => {
            let mut parts = flatten_member_chain(&m.object)?;
            parts.push(m.property.name.as_str());
            Some(parts)
        }
        Expression::ParenthesizedExpression(p) => flatten_member_chain(&p.expression),
        Expression::SequenceExpression(s) => s.expressions.last().and_then(flatten_member_chain),
        Expression::TSNonNullExpression(t) => flatten_member_chain(&t.expression),
        Expression::TSAsExpression(t) => flatten_member_chain(&t.expression),
        Expression::TSInstantiationExpression(t) => flatten_member_chain(&t.expression),
        _ => None,
    }
}

fn extract_url_or_path_expr(
    expr: &Expression<'_>,
    consts: &BTreeMap<String, String>,
) -> Option<String> {
    match expr {
        Expression::StringLiteral(s) => Some(s.value.as_str().to_string()),
        Expression::Identifier(id) => consts.get(id.name.as_str()).cloned(),
        Expression::TemplateLiteral(t) => Some(render_template_literal(t, consts)),
        Expression::BinaryExpression(b) if b.operator == BinaryOperator::Addition => {
            render_concat_url_expr(expr, consts)
        }
        Expression::ParenthesizedExpression(p) => extract_url_or_path_expr(&p.expression, consts),
        Expression::TSAsExpression(t) => extract_url_or_path_expr(&t.expression, consts),
        Expression::TSSatisfiesExpression(t) => extract_url_or_path_expr(&t.expression, consts),
        Expression::TSNonNullExpression(t) => extract_url_or_path_expr(&t.expression, consts),
        _ => None,
    }
}

fn render_concat_url_expr(
    expr: &Expression<'_>,
    consts: &BTreeMap<String, String>,
) -> Option<String> {
    let mut parts = Vec::new();
    let mut has_literal = false;
    collect_concat_parts(expr, consts, &mut parts, &mut has_literal);
    if !has_literal {
        return None;
    }
    let joined = parts.concat();
    if joined.is_empty() {
        None
    } else {
        Some(joined)
    }
}

fn collect_concat_parts(
    expr: &Expression<'_>,
    consts: &BTreeMap<String, String>,
    out: &mut Vec<String>,
    has_literal: &mut bool,
) {
    if out.len() >= 32 {
        return;
    }
    match expr {
        Expression::BinaryExpression(b) if b.operator == BinaryOperator::Addition => {
            collect_concat_parts(&b.left, consts, out, has_literal);
            collect_concat_parts(&b.right, consts, out, has_literal);
        }
        Expression::StringLiteral(s) => {
            *has_literal = true;
            out.push(s.value.as_str().to_string());
        }
        Expression::Identifier(id) => {
            if let Some(val) = consts.get(id.name.as_str()) {
                *has_literal = true;
                out.push(val.clone());
            } else {
                out.push(format!("{{{}}}", id.name.as_str()));
            }
        }
        Expression::TemplateLiteral(t) => {
            *has_literal = true;
            out.push(render_template_literal(t, consts));
        }
        Expression::ParenthesizedExpression(p) => {
            collect_concat_parts(&p.expression, consts, out, has_literal);
        }
        other => {
            let name = extract_placeholder_name(other);
            out.push(format!("{{{name}}}"));
        }
    }
}

fn render_template_literal(tpl: &TemplateLiteral<'_>, consts: &BTreeMap<String, String>) -> String {
    let mut out = String::new();
    for (idx, quasi) in tpl.quasis.iter().enumerate() {
        let segment = quasi
            .value
            .cooked
            .as_ref()
            .map(|c| c.as_str())
            .unwrap_or_else(|| quasi.value.raw.as_str());
        out.push_str(segment);
        if let Some(expr) = tpl.expressions.get(idx) {
            if let Expression::Identifier(id) = expr
                && let Some(val) = consts.get(id.name.as_str())
            {
                out.push_str(val);
            } else {
                let param_name = extract_placeholder_name(expr);
                out.push('{');
                out.push_str(&param_name);
                out.push('}');
            }
        }
    }
    out
}

pub(crate) fn extract_placeholder_name(expr: &Expression<'_>) -> String {
    match expr {
        Expression::Identifier(id) => id.name.as_str().to_string(),
        Expression::StaticMemberExpression(m) => m.property.name.as_str().to_string(),
        Expression::CallExpression(c) => c
            .arguments
            .first()
            .and_then(Argument::as_expression)
            .map(extract_placeholder_name)
            .unwrap_or_else(|| "param".to_string()),
        Expression::ParenthesizedExpression(p) => extract_placeholder_name(&p.expression),
        Expression::TSAsExpression(t) => extract_placeholder_name(&t.expression),
        Expression::TSNonNullExpression(t) => extract_placeholder_name(&t.expression),
        // `v?.id` is named like `v.id`.
        Expression::ChainExpression(c) => match &c.expression {
            ChainElement::StaticMemberExpression(m) => m.property.name.as_str().to_string(),
            _ => "param".to_string(),
        },
        _ => "param".to_string(),
    }
}

fn extract_object_string_prop(
    expr: &Expression<'_>,
    key_name: &str,
    consts: &BTreeMap<String, String>,
) -> Option<String> {
    match expr {
        Expression::ObjectExpression(obj) => {
            for prop in &obj.properties {
                if let ObjectPropertyKind::ObjectProperty(p) = prop {
                    let matches_key = match &p.key {
                        PropertyKey::StaticIdentifier(id) => id.name.as_str() == key_name,
                        PropertyKey::StringLiteral(s) => s.value.as_str() == key_name,
                        _ => false,
                    };
                    if matches_key {
                        return extract_url_or_path_expr(&p.value, consts);
                    }
                }
            }
            None
        }
        Expression::ParenthesizedExpression(p) => {
            extract_object_string_prop(&p.expression, key_name, consts)
        }
        Expression::TSAsExpression(t) => {
            extract_object_string_prop(&t.expression, key_name, consts)
        }
        Expression::TSSatisfiesExpression(t) => {
            extract_object_string_prop(&t.expression, key_name, consts)
        }
        _ => None,
    }
}

fn normalize_extracted_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    // Strip query strings / fragments while preserving the scheme+host origin for absolute
    // `http://`, `https://`, `ws://`, and `wss://` URLs so downstream filters can reject noisy
    // third-party hosts (such as `w3.org` SVG/MathML namespaces) and detect dedicated origins.
    let without_query = trimmed.split(['?', '#']).next().unwrap_or(trimmed).trim();
    if (without_query.starts_with("http://")
        || without_query.starts_with("https://")
        || without_query.starts_with("ws://")
        || without_query.starts_with("wss://"))
        && let Ok(parsed) = url::Url::parse(without_query)
    {
        let unescaped_path = parsed
            .path()
            .replace("%7B", "{")
            .replace("%7D", "}")
            .replace("%7b", "{")
            .replace("%7d", "}");
        return format!("{}{}", parsed.origin().ascii_serialization(), unescaped_path);
    }
    without_query.to_string()
}

/// Extracts named GraphQL `query` and `mutation` operations from JS/TS source,
/// supporting `gql`/`graphql` tagged templates, template literals, and minified string definitions.
pub fn extract_js_graphql_operations(source: &str) -> Vec<JsGraphqlOperation> {
    static GQL_RE: OnceLock<Option<regex::Regex>> = OnceLock::new();
    let Some(re) = GQL_RE
        .get_or_init(|| {
            regex::Regex::new(
                r#"(?:^|["'`\s\\n;,(])(query|mutation)\s+([A-Z][A-Za-z0-9_]+)\s*(?:\([^)]*\))?\s*\{"#,
            )
            .ok()
        })
        .as_ref()
    else {
        return Vec::new();
    };
    let mut ops = BTreeSet::new();
    for cap in re.captures_iter(source) {
        if let (Some(kind), Some(name)) = (cap.get(1), cap.get(2)) {
            let name_str = name.as_str();
            if (2..=61).contains(&name_str.len()) && cap.get(0).is_some_and(|m| m.as_str().len() <= 512) {
                ops.insert(JsGraphqlOperation {
                    kind: kind.as_str().to_ascii_lowercase(),
                    name: name_str.to_string(),
                });
            }
        }
    }
    ops.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolute_urls_preserve_origin_and_template_placeholders() {
        let js = r#"
            const a = (id) => fetch(`https://api.modrinth.com/v2/project/${id}?featured=true`);
            const ns = new Map();
            ns.get("http://www.w3.org/2000/svg");
            ns.delete("http://www.w3.org/1998/Math/MathML");
        "#;
        let cands = extract_js_ast_endpoints(js, "bundle.js").unwrap();
        assert!(cands.iter().any(|c| {
            c.method == "GET" && c.path == "https://api.modrinth.com/v2/project/{id}"
        }));
        assert!(cands.iter().any(|c| {
            c.method == "GET" && c.path == "http://www.w3.org/2000/svg"
        }));
        assert!(cands.iter().any(|c| {
            c.method == "DELETE" && c.path == "http://www.w3.org/1998/Math/MathML"
        }));
    }

    #[test]
    fn extract_js_graphql_operations_finds_gql_tagged_and_minified_queries_and_mutations() {
        let js = r#"
            const Q1 = gql`query GetViewer($withEmail: Boolean) { viewer { id name } }`;
            const M1 = graphql`mutation CreateOrder($input: OrderInput!) { createOrder(input: $input) { id } }`;
            const min = "query ListCollectives($limit: Int){collectives(limit:$limit){slug}}";
            const prose = "this query should not match because lowercase";
        "#;
        let ops = extract_js_graphql_operations(js);
        assert_eq!(
            ops,
            vec![
                JsGraphqlOperation {
                    kind: "mutation".to_string(),
                    name: "CreateOrder".to_string(),
                },
                JsGraphqlOperation {
                    kind: "query".to_string(),
                    name: "GetViewer".to_string(),
                },
                JsGraphqlOperation {
                    kind: "query".to_string(),
                    name: "ListCollectives".to_string(),
                },
            ]
        );
    }

    #[test]
    fn extracts_websocket_and_eventsource_new_expressions() {
        let js = r#"
            const ws1 = new WebSocket("wss://stream.example.test/ws/ticker");
            const ws2 = (room) => new window.WebSocket(`ws://chat.example.test/rooms/${room}`);
            const sse1 = new EventSource("/api/v1/events");
            const sse2 = (id) => new globalThis.EventSource(`/api/v1/jobs/${id}/stream`);
        "#;
        let cands = extract_js_ast_endpoints(js, "realtime.js").unwrap();
        assert!(
            cands.iter().any(|c| c.method == "WS"
                && c.path == "wss://stream.example.test/ws/ticker"
                && c.call_site == "new WebSocket"),
            "cands={cands:?}"
        );
        assert!(
            cands.iter().any(|c| c.method == "WS"
                && c.path == "ws://chat.example.test/rooms/{room}"
                && c.call_site == "new window.WebSocket"),
            "cands={cands:?}"
        );
        assert!(
            cands.iter().any(|c| c.method == "SSE"
                && c.path == "/api/v1/events"
                && c.call_site == "new EventSource"),
            "cands={cands:?}"
        );
        assert!(
            cands.iter().any(|c| c.method == "SSE"
                && c.path == "/api/v1/jobs/{id}/stream"
                && c.call_site == "new globalThis.EventSource"),
            "cands={cands:?}"
        );
    }

    #[test]
    fn extracts_nuxt3_fetch_use_fetch_use_async_data_and_ofetch() {
        let js = r#"
            const api = $fetch.create({ baseURL: "/api/v2" });
            async function run(id) {
                await $fetch("/api/v1/modules");
                await $fetch(`/api/v1/modules/${id}`, { method: "DELETE" });
                await $fetch.raw("/api/v1/stats", { method: "POST" });
                await ofetch("/api/v1/search", { method: "PUT" });
                await api("/releases", { method: "PATCH" });
                const { data } = useFetch("/api/v1/docs");
                const { data: item } = useFetch(() => `/api/v1/items/${id}`, { method: "POST" });
                const { data: asyncRes } = useAsyncData("/api/v1/overview", () => $fetch("/api/v1/inner"));
            }
        "#;
        let cands = extract_js_ast_endpoints(js, "nuxt_app.ts").unwrap();
        let pairs: BTreeSet<(&str, &str)> = cands
            .iter()
            .map(|c| (c.method.as_str(), c.path.as_str()))
            .collect();
        assert!(pairs.contains(&("GET", "/api/v1/modules")), "pairs={pairs:?}");
        assert!(pairs.contains(&("DELETE", "/api/v1/modules/{id}")), "pairs={pairs:?}");
        assert!(pairs.contains(&("POST", "/api/v1/stats")), "pairs={pairs:?}");
        assert!(pairs.contains(&("PUT", "/api/v1/search")), "pairs={pairs:?}");
        assert!(pairs.contains(&("PATCH", "/api/v2/releases")), "pairs={pairs:?}");
        assert!(pairs.contains(&("GET", "/api/v1/docs")), "pairs={pairs:?}");
        assert!(pairs.contains(&("POST", "/api/v1/items/{id}")), "pairs={pairs:?}");
        assert!(pairs.contains(&("GET", "/api/v1/overview")), "pairs={pairs:?}");
        assert!(pairs.contains(&("GET", "/api/v1/inner")), "pairs={pairs:?}");
    }

    #[test]
    fn extracts_rxjs_websocket_string_and_config_object_calls() {
        let js = r#"
            import { webSocket } from "rxjs/webSocket";
            const feed1 = webSocket("wss://mempool.space/api/v1/ws");
            const feed2 = (net) => rxjs.webSocket({ url: `wss://mempool.space/${net}/api/v1/ws`, openObserver: {} });
        "#;
        let cands = extract_js_ast_endpoints(js, "websocket.service.ts").unwrap();
        assert!(
            cands.iter().any(|c| c.method == "WS"
                && c.path == "wss://mempool.space/api/v1/ws"
                && c.call_site == "webSocket"),
            "cands={cands:?}"
        );
        assert!(
            cands.iter().any(|c| c.method == "WS"
                && c.path == "wss://mempool.space/{net}/api/v1/ws"
                && c.call_site == "rxjs.webSocket"),
            "cands={cands:?}"
        );
    }
}
