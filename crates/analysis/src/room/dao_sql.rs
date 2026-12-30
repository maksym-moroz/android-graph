//! Pinned `sqlparser` (`SQLiteDialect`) AST walker for Room DAO `@Query` statements.
//!
//! Traverses CTEs using unique **lexical CTE IDs** (handling SQLite forward references, nested
//! shadowing, outer-dependency propagation, and strict SQLite recursive `UNION` shape checks),
//! derived tables, JOINs, comma joins, compound queries (`UNION`/`INTERSECT`/`EXCEPT`),
//! subqueries in projections/filters/functions/CASE/window frames/LIMIT/ORDER BY, and
//! `INSERT`/`REPLACE`/`UPDATE`/`DELETE` targets. Unrecognized syntax, non-`main` schema
//! qualifiers, table-valued functions, circular CTEs, and unsupported statements set
//! `incomplete_coverage = true`.

use std::collections::{BTreeMap, BTreeSet};

use sqlparser::ast::{
    Delete, Distinct, Expr, FromTable, FunctionArg, FunctionArgExpr, FunctionArgumentClause,
    FunctionArguments, GroupByExpr, Insert, JoinConstraint, JoinOperator, LimitClause, ObjectName,
    ObjectNamePart, OnInsert, OrderBy, OrderByKind, Query, Select, SelectItem, SetExpr,
    SetOperator, Statement, TableFactor, TableObject, TableWithJoins, Update, UpdateTableFromKind,
    Values, WindowFrameBound, With,
};
use sqlparser::dialect::SQLiteDialect;
use sqlparser::parser::Parser;

use crate::id::sqlite_ident_fold;
use crate::model::room::RoomAccessKind;

/// Result of statically analyzing a Room `@Query` SQL string.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SqlAnalysisResult {
    /// Unique `(access_kind, raw_unquoted_table_name)` pairs in deterministic order.
    pub accesses: Vec<(RoomAccessKind, String)>,
    /// Named bind parameters (e.g. `:filterNewsIds`) discovered in the query.
    pub bind_params: Vec<String>,
    /// `true` when parsing failed or any construct could not be exhaustively analyzed.
    pub incomplete_coverage: bool,
}

/// Parses and walks a static SQLite query string using `sqlparser::dialect::SQLiteDialect`.
pub fn analyze_sql(sql: &str) -> SqlAnalysisResult {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return SqlAnalysisResult {
            accesses: Vec::new(),
            bind_params: Vec::new(),
            incomplete_coverage: true,
        };
    }

    let dialect = SQLiteDialect {};
    // sqlparser's SQLiteDialect rejects standalone `REPLACE INTO ...`; rewrite a leading
    // `REPLACE INTO` keyword to `INSERT OR REPLACE INTO` (preserving exact table/columns/values).
    let normalized_sql = {
        let mut words = trimmed.split_whitespace();
        match (words.next(), words.next()) {
            (Some(w1), Some(w2))
                if w1.eq_ignore_ascii_case("REPLACE") && w2.eq_ignore_ascii_case("INTO") =>
            {
                let rest_start = trimmed
                    .find(w2)
                    .map(|idx| idx + w2.len())
                    .unwrap_or(trimmed.len());
                format!("INSERT OR REPLACE INTO{}", &trimmed[rest_start..])
            }
            _ => trimmed.to_string(),
        }
    };
    let stmts = match Parser::parse_sql(&dialect, &normalized_sql) {
        Ok(s) if !s.is_empty() => s,
        _ => {
            return SqlAnalysisResult {
                accesses: Vec::new(),
                bind_params: Vec::new(),
                incomplete_coverage: true,
            };
        }
    };

    let mut walker = SqlWalker::default();
    if stmts.len() > 1 {
        walker.incomplete = true;
    }

    let empty_scope = BTreeMap::new();
    for stmt in &stmts {
        walker.visit_statement(stmt, &empty_scope);
    }

    SqlAnalysisResult {
        accesses: walker.accesses.into_iter().collect(),
        bind_params: walker.bind_params.into_iter().collect(),
        incomplete_coverage: walker.incomplete,
    }
}

/// Lexical scope mapping folded CTE name -> unique monotonic CTE definition ID.
type CteScope = BTreeMap<String, usize>;

/// Tracks position and exact count of references to the current candidate recursive CTE
/// directly inside the primary [`SqlWalker`] traversal (eliminating duplicate AST walkers).
struct RecTermTracker {
    target_id: usize,
    /// `true` strictly while visiting top-level `FROM` / `JOIN` table factors of the recursive
    /// term's root `SELECT` (never inside subqueries, WHERE, ON, projection, etc.).
    in_allowed_from: bool,
    valid_from_count: usize,
    invalid_hit: bool,
}

#[derive(Default)]
struct SqlWalker {
    next_cte_id: usize,
    accesses: BTreeSet<(RoomAccessKind, String)>,
    bind_params: BTreeSet<String>,
    /// Stack of lexical CTE dependency collectors storing unique CTE IDs (never raw names!).
    active_cte_deps: Vec<BTreeSet<usize>>,
    /// Stack of active recursive-term trackers. Outer trackers stay on the stack (with
    /// `in_allowed_from = false`) when entering nested WITH clauses so references to an
    /// enclosing recursive target inside a nested WITH are always caught as disallowed!
    rec_trackers: Vec<RecTermTracker>,
    incomplete: bool,
}

impl SqlWalker {
    fn alloc_cte_id(&mut self) -> usize {
        let id = self.next_cte_id;
        self.next_cte_id += 1;
        id
    }

    fn record_table(&mut self, name: &ObjectName, kind: RoomAccessKind, ctes: &CteScope) {
        match resolve_table_object_name(name) {
            TableNameResolution::Local {
                name: unquoted,
                explicit_main,
            } => {
                let folded = sqlite_ident_fold(&unquoted);
                // CTEs shadow ONLY unqualified read references; `main.t` always reads physical `t`.
                if kind == RoomAccessKind::SqlRead
                    && !explicit_main
                    && let Some(&cte_id) = ctes.get(&folded)
                {
                    if let Some(deps) = self.active_cte_deps.last_mut() {
                        deps.insert(cte_id);
                    }
                    for tracker in &mut self.rec_trackers {
                        if tracker.target_id == cte_id {
                            if tracker.in_allowed_from {
                                tracker.valid_from_count += 1;
                            } else {
                                tracker.invalid_hit = true;
                            }
                        }
                    }
                    return;
                }
                self.accesses.insert((kind, unquoted));
            }
            TableNameResolution::NonMainOrComplex => {
                self.incomplete = true;
            }
        }
    }

    fn visit_statement(&mut self, stmt: &Statement, outer_ctes: &CteScope) {
        match stmt {
            Statement::Query(query) => self.visit_query(query, outer_ctes),
            Statement::Insert(insert) => self.visit_insert(insert, outer_ctes),
            Statement::Update(update) => self.visit_update(update, outer_ctes),
            Statement::Delete(delete) => self.visit_delete(delete, outer_ctes),
            _ => self.incomplete = true,
        }
    }

    fn visit_with(&mut self, with: &With, outer_ctes: &CteScope) -> CteScope {
        // Assign a fresh unique lexical ID to every CTE in this WITH clause.
        let mut scope = outer_ctes.clone();
        let mut current_defs: Vec<(String, usize)> = Vec::with_capacity(with.cte_tables.len());
        let mut current_ids: BTreeSet<usize> = BTreeSet::new();
        for cte in &with.cte_tables {
            let folded = sqlite_ident_fold(&cte.alias.name.value);
            let id = self.alloc_cte_id();
            scope.insert(folded.clone(), id);
            current_defs.push((folded, id));
            current_ids.insert(id);
        }

        let mut dep_graph: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
        let mut outer_propagated: BTreeSet<usize> = BTreeSet::new();
        let mut valid_union_recursive: BTreeSet<usize> = BTreeSet::new();

        // Entering a nested WITH clause disables `in_allowed_from` on all enclosing trackers
        // while keeping them active on the stack so nested references to outer recursive CTEs
        // are caught accurately (lexical IDs keep shadowed inner names independent!).
        let saved_outer_flags: Vec<bool> = self
            .rec_trackers
            .iter_mut()
            .map(|t| {
                let prev = t.in_allowed_from;
                t.in_allowed_from = false;
                prev
            })
            .collect();

        for (cte, (_, cte_id)) in with.cte_tables.iter().zip(current_defs.iter()) {
            let mut valid_self_union = false;
            self.active_cte_deps.push(BTreeSet::new());

            if let SetExpr::SetOperation {
                left,
                op: SetOperator::Union,
                right,
                ..
            } = cte.query.body.as_ref()
                && cte.query.with.is_none()
                && let SetExpr::Select(right_sel) = right.as_ref()
            {
                // Walk left (initial term) directly with our primary walker.
                self.active_cte_deps.push(BTreeSet::new());
                self.visit_set_expr(left, &scope);
                let left_deps = self.active_cte_deps.pop().unwrap_or_default();
                if let Some(cur_deps) = self.active_cte_deps.last_mut() {
                    cur_deps.extend(left_deps.iter().copied());
                }
                let left_refs_self = left_deps.contains(cte_id);

                // Walk right (recursive term) directly with our primary walker + exact count tracker.
                self.rec_trackers.push(RecTermTracker {
                    target_id: *cte_id,
                    in_allowed_from: true,
                    valid_from_count: 0,
                    invalid_hit: false,
                });
                self.visit_select_with_root_from(right_sel, &scope, true);
                let tracker = self.rec_trackers.pop().expect("tracker pushed");

                // Also walk outer ORDER BY / LIMIT / FETCH with no allowed top-level FROM.
                self.rec_trackers.push(RecTermTracker {
                    target_id: *cte_id,
                    in_allowed_from: false,
                    valid_from_count: 0,
                    invalid_hit: false,
                });
                self.visit_query_tail(&cte.query, &scope);
                let tail_tracker = self.rec_trackers.pop().expect("tail tracker pushed");

                if !left_refs_self
                    && tracker.valid_from_count == 1
                    && !tracker.invalid_hit
                    && tail_tracker.valid_from_count == 0
                    && !tail_tracker.invalid_hit
                {
                    valid_self_union = true;
                }
            } else {
                self.visit_query(&cte.query, &scope);
            }

            let deps = self.active_cte_deps.pop().unwrap_or_default();

            let mut local_deps = BTreeSet::new();
            for d in deps {
                if current_ids.contains(&d) {
                    local_deps.insert(d);
                } else {
                    outer_propagated.insert(d);
                }
            }

            if valid_self_union {
                valid_union_recursive.insert(*cte_id);
            }
            dep_graph.insert(*cte_id, local_deps);
        }

        for (t, prev) in self.rec_trackers.iter_mut().zip(saved_outer_flags) {
            t.in_allowed_from = prev;
        }

        if let Some(parent_deps) = self.active_cte_deps.last_mut() {
            parent_deps.extend(outer_propagated);
        }

        // Flag any cycle that is NOT a strictly validated self-recursive UNION/UNION ALL CTE.
        for &(_, cte_id) in &current_defs {
            let mut visited = BTreeSet::new();
            if has_invalid_cte_cycle(
                cte_id,
                cte_id,
                &dep_graph,
                &valid_union_recursive,
                &mut visited,
            ) {
                self.incomplete = true;
            }
        }

        scope
    }

    fn visit_query(&mut self, query: &Query, outer_ctes: &CteScope) {
        let scope = match &query.with {
            Some(with) => self.visit_with(with, outer_ctes),
            None => outer_ctes.clone(),
        };
        if !query.locks.is_empty()
            || query.for_clause.is_some()
            || query.settings.is_some()
            || query.format_clause.is_some()
            || !query.pipe_operators.is_empty()
        {
            self.incomplete = true;
        }
        self.visit_set_expr(&query.body, &scope);
        self.visit_query_tail(query, &scope);
    }

    fn visit_query_tail(&mut self, query: &Query, scope: &CteScope) {
        if let Some(order_by) = &query.order_by {
            self.visit_order_by(order_by, scope);
        }
        if let Some(limit_clause) = &query.limit_clause {
            self.visit_limit_clause(limit_clause, scope);
        }
        if let Some(fetch) = &query.fetch
            && let Some(qty) = &fetch.quantity
        {
            self.visit_expr(qty, scope);
        }
    }

    fn visit_set_expr(&mut self, set_expr: &SetExpr, ctes: &CteScope) {
        match set_expr {
            SetExpr::Select(select) => self.visit_select(select, ctes),
            SetExpr::Query(q) => self.visit_query(q, ctes),
            SetExpr::SetOperation { left, right, .. } => {
                self.visit_set_expr(left, ctes);
                self.visit_set_expr(right, ctes);
            }
            SetExpr::Values(values) => self.visit_values(values, ctes),
            SetExpr::Insert(stmt) | SetExpr::Update(stmt) | SetExpr::Delete(stmt) => {
                self.visit_statement(stmt, ctes);
            }
            _ => self.incomplete = true,
        }
    }

    fn visit_values(&mut self, values: &Values, ctes: &CteScope) {
        for row in &values.rows {
            for expr in &row.content {
                self.visit_expr(expr, ctes);
            }
        }
    }

    fn visit_select(&mut self, select: &Select, ctes: &CteScope) {
        self.visit_select_with_root_from(select, ctes, false);
    }

    fn visit_select_with_root_from(
        &mut self,
        select: &Select,
        ctes: &CteScope,
        allow_top_from: bool,
    ) {
        if !select.lateral_views.is_empty()
            || select.prewhere.is_some()
            || !select.connect_by.is_empty()
            || select.into.is_some()
            || select.top.is_some()
            || !select.cluster_by.is_empty()
            || !select.distribute_by.is_empty()
            || !select.sort_by.is_empty()
        {
            self.incomplete = true;
        }
        let prev_allowed = self.rec_trackers.last().map(|t| t.in_allowed_from);
        if let Some(t) = self.rec_trackers.last_mut() {
            t.in_allowed_from = false;
        }
        if let Some(Distinct::On(exprs)) = &select.distinct {
            for e in exprs {
                self.visit_expr(e, ctes);
            }
        }
        for item in &select.projection {
            self.visit_select_item(item, ctes);
        }
        for twj in &select.from {
            if let Some(t) = self.rec_trackers.last_mut() {
                t.in_allowed_from = allow_top_from;
            }
            self.visit_table_with_joins(twj, ctes, RoomAccessKind::SqlRead);
        }
        if let Some(t) = self.rec_trackers.last_mut() {
            t.in_allowed_from = false;
        }
        if let Some(selection) = &select.selection {
            self.visit_expr(selection, ctes);
        }
        match &select.group_by {
            GroupByExpr::All(_) => {}
            GroupByExpr::Expressions(exprs, _) => {
                for e in exprs {
                    self.visit_expr(e, ctes);
                }
            }
        }
        if let Some(having) = &select.having {
            self.visit_expr(having, ctes);
        }
        if let Some(qualify) = &select.qualify {
            self.visit_expr(qualify, ctes);
        }
        for nw in &select.named_window {
            if let sqlparser::ast::NamedWindowExpr::WindowSpec(spec) = &nw.1 {
                self.visit_window_spec(spec, ctes);
            }
        }
        if let (Some(t), Some(prev)) = (self.rec_trackers.last_mut(), prev_allowed) {
            t.in_allowed_from = prev;
        }
    }

    fn visit_select_item(&mut self, item: &SelectItem, ctes: &CteScope) {
        match item {
            SelectItem::UnnamedExpr(expr)
            | SelectItem::ExprWithAlias { expr, .. }
            | SelectItem::ExprWithAliases { expr, .. } => {
                self.visit_expr(expr, ctes);
            }
            SelectItem::QualifiedWildcard(_, _) | SelectItem::Wildcard(_) => {}
        }
    }

    fn visit_table_with_joins(
        &mut self,
        twj: &TableWithJoins,
        ctes: &CteScope,
        primary_kind: RoomAccessKind,
    ) {
        self.visit_table_factor(&twj.relation, ctes, primary_kind);
        for join in &twj.joins {
            self.visit_table_factor(&join.relation, ctes, RoomAccessKind::SqlRead);
            let constraint = match &join.join_operator {
                JoinOperator::Join(c)
                | JoinOperator::Inner(c)
                | JoinOperator::Left(c)
                | JoinOperator::LeftOuter(c)
                | JoinOperator::Right(c)
                | JoinOperator::RightOuter(c)
                | JoinOperator::FullOuter(c)
                | JoinOperator::CrossJoin(c)
                | JoinOperator::Semi(c)
                | JoinOperator::LeftSemi(c)
                | JoinOperator::RightSemi(c)
                | JoinOperator::Anti(c)
                | JoinOperator::LeftAnti(c)
                | JoinOperator::RightAnti(c)
                | JoinOperator::StraightJoin(c) => Some(c),
                JoinOperator::CrossApply
                | JoinOperator::OuterApply
                | JoinOperator::ArrayJoin
                | JoinOperator::LeftArrayJoin
                | JoinOperator::InnerArrayJoin => {
                    self.incomplete = true;
                    None
                }
                JoinOperator::AsOf {
                    match_condition,
                    constraint,
                } => {
                    self.visit_expr(match_condition, ctes);
                    Some(constraint)
                }
            };
            if let Some(JoinConstraint::On(expr)) = constraint {
                let prev = self.rec_trackers.last().map(|t| t.in_allowed_from);
                if let Some(t) = self.rec_trackers.last_mut() {
                    t.in_allowed_from = false;
                }
                self.visit_expr(expr, ctes);
                if let (Some(t), Some(p)) = (self.rec_trackers.last_mut(), prev) {
                    t.in_allowed_from = p;
                }
            }
        }
    }

    fn visit_table_factor(
        &mut self,
        factor: &TableFactor,
        ctes: &CteScope,
        access_kind: RoomAccessKind,
    ) {
        match factor {
            TableFactor::Table {
                name,
                args,
                with_hints,
                version,
                json_path,
                sample,
                partitions,
                ..
            } => {
                if !with_hints.is_empty()
                    || version.is_some()
                    || json_path.is_some()
                    || sample.is_some()
                    || !partitions.is_empty()
                {
                    self.incomplete = true;
                }
                if let Some(tf_args) = args {
                    self.incomplete = true;
                    for arg in &tf_args.args {
                        self.visit_function_arg(arg, ctes);
                    }
                } else {
                    self.record_table(name, access_kind, ctes);
                }
            }
            TableFactor::Derived { subquery, .. } => {
                self.visit_query(subquery, ctes);
            }
            TableFactor::TableFunction { expr, .. } => {
                self.incomplete = true;
                self.visit_expr(expr, ctes);
            }
            TableFactor::Function { args, .. } => {
                self.incomplete = true;
                for arg in args {
                    self.visit_function_arg(arg, ctes);
                }
            }
            TableFactor::NestedJoin {
                table_with_joins, ..
            } => {
                self.visit_table_with_joins(table_with_joins, ctes, access_kind);
            }
            _ => {
                self.incomplete = true;
            }
        }
    }

    fn visit_insert(&mut self, insert: &Insert, outer_ctes: &CteScope) {
        let empty = CteScope::new();
        match &insert.table {
            TableObject::TableName(name) => {
                self.record_table(name, RoomAccessKind::SqlWrite, &empty);
            }
            TableObject::TableFunction(_) | TableObject::TableQuery(_) => {
                self.incomplete = true;
            }
        }
        if let Some(source) = &insert.source {
            self.visit_query(source, outer_ctes);
        }
        for assign in &insert.assignments {
            self.visit_expr(&assign.value, outer_ctes);
        }
        if let Some(on) = &insert.on {
            self.visit_on_insert(on, outer_ctes);
        }
        if let Some(returning) = &insert.returning {
            for item in returning {
                self.visit_select_item(item, outer_ctes);
            }
        }
    }

    fn visit_on_insert(&mut self, on: &OnInsert, ctes: &CteScope) {
        match on {
            OnInsert::OnConflict(oc) => {
                if let sqlparser::ast::OnConflictAction::DoUpdate(do_update) = &oc.action {
                    for assign in &do_update.assignments {
                        self.visit_expr(&assign.value, ctes);
                    }
                    if let Some(selection) = &do_update.selection {
                        self.visit_expr(selection, ctes);
                    }
                }
            }
            OnInsert::DuplicateKeyUpdate(assignments) => {
                for assign in assignments {
                    self.visit_expr(&assign.value, ctes);
                }
            }
            _ => self.incomplete = true,
        }
    }

    fn visit_update(&mut self, update: &Update, outer_ctes: &CteScope) {
        self.visit_table_with_joins(&update.table, outer_ctes, RoomAccessKind::SqlWrite);
        for assign in &update.assignments {
            self.visit_expr(&assign.value, outer_ctes);
        }
        if let Some(from) = &update.from {
            match from {
                UpdateTableFromKind::BeforeSet(tables)
                | UpdateTableFromKind::AfterSet(tables) => {
                    for twj in tables {
                        self.visit_table_with_joins(twj, outer_ctes, RoomAccessKind::SqlRead);
                    }
                }
            }
        }
        if let Some(selection) = &update.selection {
            self.visit_expr(selection, outer_ctes);
        }
        if let Some(returning) = &update.returning {
            for item in returning {
                self.visit_select_item(item, outer_ctes);
            }
        }
        for ob in &update.order_by {
            self.visit_expr(&ob.expr, outer_ctes);
        }
        if let Some(limit) = &update.limit {
            self.visit_expr(limit, outer_ctes);
        }
    }

    fn visit_delete(&mut self, delete: &Delete, outer_ctes: &CteScope) {
        let from_tables = match &delete.from {
            FromTable::WithFromKeyword(t) | FromTable::WithoutKeyword(t) => t,
        };
        for twj in from_tables {
            self.visit_table_with_joins(twj, outer_ctes, RoomAccessKind::SqlWrite);
        }
        if let Some(using) = &delete.using {
            for twj in using {
                self.visit_table_with_joins(twj, outer_ctes, RoomAccessKind::SqlRead);
            }
        }
        if let Some(selection) = &delete.selection {
            self.visit_expr(selection, outer_ctes);
        }
        if let Some(returning) = &delete.returning {
            for item in returning {
                self.visit_select_item(item, outer_ctes);
            }
        }
        for ob in &delete.order_by {
            self.visit_expr(&ob.expr, outer_ctes);
        }
        if let Some(limit) = &delete.limit {
            self.visit_expr(limit, outer_ctes);
        }
    }

    fn visit_order_by(&mut self, order_by: &OrderBy, ctes: &CteScope) {
        if let OrderByKind::Expressions(exprs) = &order_by.kind {
            for ob in exprs {
                self.visit_expr(&ob.expr, ctes);
            }
        }
    }

    fn visit_limit_clause(&mut self, limit_clause: &LimitClause, ctes: &CteScope) {
        match limit_clause {
            LimitClause::LimitOffset {
                limit,
                offset,
                limit_by,
            } => {
                if let Some(l) = limit {
                    self.visit_expr(l, ctes);
                }
                if let Some(o) = offset {
                    self.visit_expr(&o.value, ctes);
                }
                for e in limit_by {
                    self.visit_expr(e, ctes);
                }
            }
            LimitClause::OffsetCommaLimit { offset, limit } => {
                self.visit_expr(offset, ctes);
                self.visit_expr(limit, ctes);
            }
        }
    }

    fn visit_window_spec(&mut self, spec: &sqlparser::ast::WindowSpec, ctes: &CteScope) {
        for e in &spec.partition_by {
            self.visit_expr(e, ctes);
        }
        for ob in &spec.order_by {
            self.visit_expr(&ob.expr, ctes);
        }
        if let Some(frame) = &spec.window_frame {
            self.visit_window_frame_bound(&frame.start_bound, ctes);
            if let Some(end) = &frame.end_bound {
                self.visit_window_frame_bound(end, ctes);
            }
        }
    }

    fn visit_window_frame_bound(&mut self, bound: &WindowFrameBound, ctes: &CteScope) {
        match bound {
            WindowFrameBound::CurrentRow
            | WindowFrameBound::Preceding(None)
            | WindowFrameBound::Following(None) => {}
            WindowFrameBound::Preceding(Some(expr)) | WindowFrameBound::Following(Some(expr)) => {
                self.visit_expr(expr, ctes);
            }
        }
    }

    fn visit_function_arg(&mut self, arg: &FunctionArg, ctes: &CteScope) {
        match arg {
            FunctionArg::Unnamed(arg_expr)
            | FunctionArg::Named { arg: arg_expr, .. }
            | FunctionArg::ExprNamed { arg: arg_expr, .. } => match arg_expr {
                FunctionArgExpr::Expr(e) => self.visit_expr(e, ctes),
                FunctionArgExpr::QualifiedWildcard(_)
                | FunctionArgExpr::Wildcard
                | FunctionArgExpr::WildcardWithOptions(_) => {}
            },
        }
    }

    fn visit_expr(&mut self, expr: &Expr, ctes: &CteScope) {
        match expr {
            Expr::Identifier(_)
            | Expr::CompoundIdentifier(_)
            | Expr::Wildcard(_)
            | Expr::QualifiedWildcard(_, _)
            | Expr::TypedString(_) => {}
            Expr::Value(val) => {
                if let sqlparser::ast::Value::Placeholder(name) = &val.value
                    && name.starts_with(':')
                {
                    self.bind_params.insert(name.clone());
                }
            }
            Expr::Subquery(q) => self.visit_query(q, ctes),
            Expr::Exists { subquery, .. } => self.visit_query(subquery, ctes),
            Expr::In { expr, target, .. } => {
                self.visit_expr(expr, ctes);
                match target {
                    sqlparser::ast::InTarget::List(list) => {
                        for item in list {
                            self.visit_expr(item, ctes);
                        }
                    }
                    sqlparser::ast::InTarget::Subquery(subquery) => {
                        self.visit_query(subquery, ctes);
                    }
                    sqlparser::ast::InTarget::Unnest(array_expr) => {
                        self.visit_expr(array_expr, ctes);
                    }
                    sqlparser::ast::InTarget::Table { name, args } => {
                        if let Some(tf_args) = args {
                            self.incomplete = true;
                            for arg in tf_args {
                                self.visit_function_arg(arg, ctes);
                            }
                        } else {
                            self.record_table(name, RoomAccessKind::SqlRead, ctes);
                        }
                    }
                }
            }
            Expr::Between {
                expr, low, high, ..
            } => {
                self.visit_expr(expr, ctes);
                self.visit_expr(low, ctes);
                self.visit_expr(high, ctes);
            }
            Expr::BinaryOp { left, right, .. } => {
                self.visit_expr(left, ctes);
                self.visit_expr(right, ctes);
            }
            Expr::UnaryOp { expr, .. }
            | Expr::Nested(expr)
            | Expr::IsNull(expr)
            | Expr::IsNotNull(expr)
            | Expr::IsTrue(expr)
            | Expr::IsNotTrue(expr)
            | Expr::IsFalse(expr)
            | Expr::IsNotFalse(expr)
            | Expr::IsUnknown(expr)
            | Expr::IsNotUnknown(expr)
            | Expr::Collate { expr, .. }
            | Expr::Cast { expr, .. }
            | Expr::Ceil { expr, .. }
            | Expr::Floor { expr, .. }
            | Expr::Extract { expr, .. }
            | Expr::CompoundFieldAccess { root: expr, .. } => {
                self.visit_expr(expr, ctes);
            }
            Expr::IsDistinctFrom(a, b) | Expr::IsNotDistinctFrom(a, b) => {
                self.visit_expr(a, ctes);
                self.visit_expr(b, ctes);
            }
            Expr::Like {
                expr,
                pattern,
                escape_char,
                ..
            }
            | Expr::ILike {
                expr,
                pattern,
                escape_char,
                ..
            }
            | Expr::SimilarTo {
                expr,
                pattern,
                escape_char,
                ..
            } => {
                self.visit_expr(expr, ctes);
                self.visit_expr(pattern, ctes);
                if let Some(esc) = escape_char {
                    self.visit_expr(esc, ctes);
                }
            }
            Expr::RLike { expr, pattern, .. } => {
                self.visit_expr(expr, ctes);
                self.visit_expr(pattern, ctes);
            }
            Expr::AnyOp { left, right, .. } | Expr::AllOp { left, right, .. } => {
                self.visit_expr(left, ctes);
                self.visit_expr(right, ctes);
            }
            Expr::Case {
                operand,
                conditions,
                else_result,
                ..
            } => {
                if let Some(op) = operand {
                    self.visit_expr(op, ctes);
                }
                for sqlparser::ast::CaseWhen { condition, result } in conditions {
                    self.visit_expr(condition, ctes);
                    self.visit_expr(result, ctes);
                }
                if let Some(el) = else_result {
                    self.visit_expr(el, ctes);
                }
            }
            Expr::Substring {
                expr,
                substring_from,
                substring_for,
                ..
            } => {
                self.visit_expr(expr, ctes);
                if let Some(f) = substring_from {
                    self.visit_expr(f, ctes);
                }
                if let Some(l) = substring_for {
                    self.visit_expr(l, ctes);
                }
            }
            Expr::Trim {
                expr,
                trim_what,
                trim_characters,
                ..
            } => {
                self.visit_expr(expr, ctes);
                if let Some(w) = trim_what {
                    self.visit_expr(w, ctes);
                }
                if let Some(chars) = trim_characters {
                    for c in chars {
                        self.visit_expr(c, ctes);
                    }
                }
            }
            Expr::Position { expr, r#in } => {
                self.visit_expr(expr, ctes);
                self.visit_expr(r#in, ctes);
            }
            Expr::Overlay {
                expr,
                overlay_what,
                overlay_from,
                overlay_for,
            } => {
                self.visit_expr(expr, ctes);
                self.visit_expr(overlay_what, ctes);
                self.visit_expr(overlay_from, ctes);
                if let Some(f) = overlay_for {
                    self.visit_expr(f, ctes);
                }
            }
            Expr::Tuple(exprs) => {
                for e in exprs {
                    self.visit_expr(e, ctes);
                }
            }
            Expr::Array(arr) => {
                for e in &arr.elem {
                    self.visit_expr(e, ctes);
                }
            }
            Expr::Function(func) => {
                match &func.args {
                    FunctionArguments::None => {}
                    FunctionArguments::Subquery(q) => self.visit_query(q, ctes),
                    FunctionArguments::List(list) => {
                        for arg in &list.args {
                            self.visit_function_arg(arg, ctes);
                        }
                        for clause in &list.clauses {
                            match clause {
                                FunctionArgumentClause::OrderBy(obs) => {
                                    for ob in obs {
                                        self.visit_expr(&ob.expr, ctes);
                                    }
                                }
                                FunctionArgumentClause::IgnoreOrRespectNulls(_)
                                | FunctionArgumentClause::Separator(_)
                                | FunctionArgumentClause::Limit(_) => {}
                                _ => {
                                    self.incomplete = true;
                                }
                            }
                        }
                    }
                }
                if let Some(filter) = &func.filter {
                    self.visit_expr(filter, ctes);
                }
                if let Some(sqlparser::ast::WindowType::WindowSpec(spec)) = &func.over {
                    self.visit_window_spec(spec, ctes);
                }
            }
            _ => {
                self.incomplete = true;
            }
        }
    }
}

fn has_invalid_cte_cycle(
    start: usize,
    cur: usize,
    graph: &BTreeMap<usize, BTreeSet<usize>>,
    valid_union_rec: &BTreeSet<usize>,
    visited: &mut BTreeSet<usize>,
) -> bool {
    let Some(nexts) = graph.get(&cur) else {
        return false;
    };
    for &next in nexts {
        if next == start {
            // Allow ONLY direct self-recursion on a strictly validated UNION/UNION ALL CTE.
            if cur == start && valid_union_rec.contains(&start) {
                continue;
            }
            return true;
        }
        if visited.insert(next)
            && has_invalid_cte_cycle(start, next, graph, valid_union_rec, visited)
        {
            return true;
        }
    }
    false
}

enum TableNameResolution {
    Local { name: String, explicit_main: bool },
    NonMainOrComplex,
}

fn resolve_table_object_name(name: &ObjectName) -> TableNameResolution {
    let idents: Option<Vec<&str>> = name
        .0
        .iter()
        .map(|part| match part {
            ObjectNamePart::Identifier(ident) => Some(ident.value.as_str()),
            _ => None,
        })
        .collect();
    let Some(parts) = idents else {
        return TableNameResolution::NonMainOrComplex;
    };
    match parts.as_slice() {
        [table] if !table.is_empty() => TableNameResolution::Local {
            name: (*table).to_string(),
            explicit_main: false,
        },
        [schema, table] if schema.eq_ignore_ascii_case("main") && !table.is_empty() => {
            TableNameResolution::Local {
                name: (*table).to_string(),
                explicit_main: true,
            }
        }
        _ => TableNameResolution::NonMainOrComplex,
    }
}
