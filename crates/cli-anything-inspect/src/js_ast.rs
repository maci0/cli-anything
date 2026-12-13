//! Real `oxc_parser` JS/TS/JSX/TSX AST route and API endpoint extractor.

use cli_anything_evidence::{ErrorKind, ToolError};
use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, ArrayExpressionElement, BinaryOperator, CallExpression, ChainElement, ClassBody,
    ClassElement, Declaration, ExportDefaultDeclarationKind, Expression, FunctionBody,
    JSXAttributeItem, JSXAttributeValue, JSXChild, JSXElement, JSXExpression, ObjectPropertyKind,
    PropertyKey, Statement, TemplateLiteral,
};
use oxc_parser::Parser;
use oxc_span::SourceType;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// A statically extracted HTTP/tRPC endpoint call site from a JS/TS/JSX/TSX AST.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsEndpointCandidate {
    pub method: String,
    pub path: String,
    pub call_site: String,
}

/// Parses JavaScript, TypeScript, JSX, or TSX source into an `oxc` AST and recursively extracts
/// `fetch`, `XMLHttpRequest.open`, `axios`, `ky`, and tRPC endpoint candidates.
pub fn extract_js_ast_endpoints(
    source: &str,
    filename: &str,
) -> Result<Vec<JsEndpointCandidate>, ToolError> {
    let allocator = Allocator::default();
    let base_type = SourceType::from_path(filename).unwrap_or_else(|_| SourceType::tsx());
    let primary_type = base_type.with_module(true);
    let parsed = Parser::new(&allocator, source, primary_type).parse();

    if !parsed.panicked {
        let mut extractor = AstEndpointExtractor::default();
        extractor.walk_statements(&parsed.program.body);
        return Ok(extractor.candidates);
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

    let mut extractor = AstEndpointExtractor::default();
    extractor.walk_statements(&fallback_parsed.program.body);
    Ok(extractor.candidates)
}

#[derive(Default)]
struct AstEndpointExtractor {
    candidates: Vec<JsEndpointCandidate>,
    seen: BTreeSet<(String, String, String)>,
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
            Statement::VariableDeclaration(d) => {
                for decl in &d.declarations {
                    if let Some(init) = &decl.init {
                        self.walk_expression(init);
                    }
                }
            }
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
            Declaration::VariableDeclaration(d) => {
                for item in &d.declarations {
                    if let Some(init) = &item.init {
                        self.walk_expression(init);
                    }
                }
            }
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

    fn inspect_call_expression(&mut self, call: &CallExpression<'_>) {
        let Some(chain) = flatten_member_chain(&call.callee) else {
            return;
        };

        // 1. fetch(url, init?), window.fetch, globalThis.fetch, or member *.fetch(url, init?)
        let is_global_fetch = chain.as_slice() == ["fetch"]
            || chain.as_slice() == ["window", "fetch"]
            || chain.as_slice() == ["globalThis", "fetch"];
        let is_member_fetch = !is_global_fetch && chain.last() == Some(&"fetch");
        if is_global_fetch || is_member_fetch {
            if let Some(first_arg) = call.arguments.first().and_then(Argument::as_expression)
                && let Some(path) = extract_url_or_path_expr(first_arg)
            {
                let trimmed = path.trim();
                let looks_like_url = trimmed.starts_with('/')
                    || trimmed.starts_with("http://")
                    || trimmed.starts_with("https://");
                if is_global_fetch || looks_like_url {
                    let method = call
                        .arguments
                        .get(1)
                        .and_then(Argument::as_expression)
                        .and_then(|e| extract_object_string_prop(e, "method"))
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
            && let Some(method_raw) = extract_url_or_path_expr(method_expr)
            && let Some(path) = extract_url_or_path_expr(url_expr)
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

        // 2. axios({ url, method }) single-argument config call
        if chain.as_slice() == ["axios"] {
            if let Some(first_arg) = call.arguments.first().and_then(Argument::as_expression)
                && let Some(path) = extract_object_string_prop(first_arg, "url")
            {
                let method = extract_object_string_prop(first_arg, "method")
                    .unwrap_or_else(|| "GET".to_string());
                self.record(method, path, "axios".to_string());
            }
            return;
        }

        // 3. axios.get/post/put/patch/delete(...) and ky.get/post/put/patch/delete(...)
        if chain.len() >= 2 {
            let client = chain[chain.len() - 2];
            let verb = chain[chain.len() - 1];
            if matches!(client, "axios" | "ky")
                && matches!(verb, "get" | "post" | "put" | "patch" | "delete" | "head" | "options")
            {
                if let Some(first_arg) = call.arguments.first().and_then(Argument::as_expression)
                    && let Some(path) = extract_url_or_path_expr(first_arg)
                {
                    self.record(verb.to_ascii_uppercase(), path, chain.join("."));
                }
                return;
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

fn extract_url_or_path_expr(expr: &Expression<'_>) -> Option<String> {
    match expr {
        Expression::StringLiteral(s) => Some(s.value.as_str().to_string()),
        Expression::TemplateLiteral(t) => Some(render_template_literal(t)),
        Expression::BinaryExpression(b) if b.operator == BinaryOperator::Addition => {
            render_concat_url_expr(expr)
        }
        Expression::ParenthesizedExpression(p) => extract_url_or_path_expr(&p.expression),
        Expression::TSAsExpression(t) => extract_url_or_path_expr(&t.expression),
        Expression::TSSatisfiesExpression(t) => extract_url_or_path_expr(&t.expression),
        Expression::TSNonNullExpression(t) => extract_url_or_path_expr(&t.expression),
        _ => None,
    }
}

fn render_concat_url_expr(expr: &Expression<'_>) -> Option<String> {
    let mut parts = Vec::new();
    let mut has_literal = false;
    collect_concat_parts(expr, &mut parts, &mut has_literal);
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

fn collect_concat_parts(expr: &Expression<'_>, out: &mut Vec<String>, has_literal: &mut bool) {
    match expr {
        Expression::BinaryExpression(b) if b.operator == BinaryOperator::Addition => {
            collect_concat_parts(&b.left, out, has_literal);
            collect_concat_parts(&b.right, out, has_literal);
        }
        Expression::StringLiteral(s) => {
            *has_literal = true;
            out.push(s.value.as_str().to_string());
        }
        Expression::TemplateLiteral(t) => {
            *has_literal = true;
            out.push(render_template_literal(t));
        }
        Expression::ParenthesizedExpression(p) => {
            collect_concat_parts(&p.expression, out, has_literal);
        }
        other => {
            let name = extract_placeholder_name(other);
            out.push(format!("{{{name}}}"));
        }
    }
}

fn render_template_literal(tpl: &TemplateLiteral<'_>) -> String {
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
            let param_name = extract_placeholder_name(expr);
            out.push('{');
            out.push_str(&param_name);
            out.push('}');
        }
    }
    out
}

fn extract_placeholder_name(expr: &Expression<'_>) -> String {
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
        _ => "param".to_string(),
    }
}

fn extract_object_string_prop(expr: &Expression<'_>, key_name: &str) -> Option<String> {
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
                        return extract_url_or_path_expr(&p.value);
                    }
                }
            }
            None
        }
        Expression::ParenthesizedExpression(p) => extract_object_string_prop(&p.expression, key_name),
        Expression::TSAsExpression(t) => extract_object_string_prop(&t.expression, key_name),
        Expression::TSSatisfiesExpression(t) => extract_object_string_prop(&t.expression, key_name),
        _ => None,
    }
}

fn normalize_extracted_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    // Strip query strings / fragments.
    let without_query = trimmed.split(['?', '#']).next().unwrap_or(trimmed).trim();
    if (without_query.starts_with("http://") || without_query.starts_with("https://"))
        && let Ok(parsed) = url::Url::parse(without_query)
    {
        return parsed.path().to_string();
    }
    without_query.to_string()
}
