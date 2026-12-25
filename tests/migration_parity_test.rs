//! Static parity between the PostgreSQL and MySQL migration trees: every migration file is
//! discovered on disk at runtime, parsed into one schema model, and compared. Neither tree may
//! hold an object the other lacks; no database is required.
//!
//! Declared representation boundaries, mapped rather than asserted equal: `UUID ≡ BINARY(16)`,
//! `TIMESTAMPTZ ≡ DATETIME(6)`, `BYTEA ≡ VARBINARY(n)`, `JSONB ≡ JSON`, server-minted PostgreSQL
//! ids vs application-supplied MySQL ids, and byte-wise email equality in both trees: a
//! `LOWER(email)` functional unique index over a binary collation, so case folds while accents,
//! ß/ss and fullwidth forms stay distinct.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::sync::LazyLock;

static PG_FILES: LazyLock<Vec<(String, String)>> = LazyLock::new(|| discover_migrations(""));
static MYSQL_FILES: LazyLock<Vec<(String, String)>> =
    LazyLock::new(|| discover_migrations("mysql"));

fn discover_migrations(subdir: &str) -> Vec<(String, String)> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("migrations")
        .join(subdir);
    let entries = std::fs::read_dir(&dir)
        .unwrap_or_else(|error| panic!("cannot read migration dir `{}`: {error}", dir.display()));
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.unwrap_or_else(|error| {
            panic!("cannot read migration dir `{}`: {error}", dir.display())
        });
        let path = entry.path();
        let is_sql = path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("sql"));
        if is_sql && path.is_file() {
            paths.push(path);
        }
    }
    paths.sort_by_key(|path| {
        path.file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default()
    });
    paths
        .into_iter()
        .map(|path| {
            let name = path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("cannot read migration `{name}`: {error}"));
            (name, text)
        })
        .collect()
}

const DECLARED_TABLES: &str =
    "users sessions verification_tokens password_reset_tokens email_outbox
oauth_accounts totp_secrets totp_used_codes two_factor_tokens
rate_limit_windows consumed_oauth_states";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Dialect {
    Postgres,
    MySql,
}

#[derive(Default)]
struct Schema {
    tables: BTreeMap<String, Table>,
    indexes: BTreeMap<String, Index>,
    /// Canonical `foreign key <table>.<column> -> <table>(<column>) ON DELETE <action>` lines.
    foreign_keys: BTreeSet<String>,
}

#[derive(Default)]
struct Table {
    columns: Vec<Column>,
    primary_key: Vec<String>,
}

struct Column {
    name: String,
    ty: String,
    nullable: bool,
    default: Option<String>,
    collation: Option<String>,
}

struct Index {
    table: String,
    columns: Vec<String>,
    unique: bool,
    /// Built on an expression (`LOWER(email)`), not the bare column.
    case_folded: bool,
}

impl Index {
    fn new(table: &str, columns: Vec<String>, unique: bool, case_folded: bool) -> Self {
        Index {
            table: table.trim().to_ascii_lowercase(),
            columns,
            unique,
            case_folded,
        }
    }
}

static TREES: LazyLock<(Schema, Schema)> = LazyLock::new(|| {
    let pg_sources: Vec<&str> = PG_FILES.iter().map(|(_, text)| text.as_str()).collect();
    let my_sources: Vec<&str> = MYSQL_FILES.iter().map(|(_, text)| text.as_str()).collect();
    (
        parse(Dialect::Postgres, &pg_sources),
        parse(Dialect::MySql, &my_sources),
    )
});

// ── Parser ───────────────────────────────────────────────────────────────────

fn parse(dialect: Dialect, files: &[impl AsRef<str>]) -> Schema {
    let mut schema = Schema::default();
    for source in files {
        let source = source.as_ref();
        for statement in split(&strip_comments(source), |c| c == ';') {
            let tokens = tokenize(statement);
            if word(tokens.first().copied(), "alter") {
                parse_alter(dialect, statement, &mut schema);
                continue;
            }
            if !word(tokens.first().copied(), "create") {
                continue;
            }
            match tokens.get(1).map(|t| t.to_ascii_uppercase()).as_deref() {
                Some("TABLE") => parse_table(dialect, &tokens, &mut schema),
                Some("INDEX") => parse_index(&tokens, 2, false, &mut schema),
                Some("UNIQUE") => parse_index(&tokens, 3, true, &mut schema),
                _ => {}
            }
        }
    }
    schema
}

fn parse_alter(dialect: Dialect, statement: &str, schema: &mut Schema) {
    let clauses = split(statement, |c| c == ',');
    let mut table = String::new();
    for (index, clause) in clauses.iter().enumerate() {
        let tokens = tokenize(clause);
        let mut at = if index == 0 {
            if !word(tokens.get(1).copied(), "table") {
                panic!("unsupported ALTER statement: `{statement}`");
            }
            table = tokens[2].trim_matches('`').to_ascii_lowercase();
            3
        } else {
            0
        };
        if !word(tokens.get(at).copied(), "add") {
            panic!("unsupported ALTER clause in `{statement}`");
        }
        at += 1;
        match tokens[at].to_ascii_uppercase().as_str() {
            "COLUMN" => {
                let column_tokens = &tokens[at + 1..];
                append_column(dialect, column_tokens, &table, schema);
            }
            "INDEX" | "KEY" => {
                let name = tokens[at + 1];
                let columns = tokens[at + 2];
                register_index(schema, name, &table, columns, false);
            }
            _ => {
                let column_tokens = &tokens[at..];
                append_column(dialect, column_tokens, &table, schema);
            }
        }
    }
}

fn append_column(dialect: Dialect, tokens: &[&str], table: &str, schema: &mut Schema) {
    let (mut column, primary) = parse_column(dialect, tokens, table, schema);
    let parsed = schema
        .tables
        .get_mut(table)
        .unwrap_or_else(|| panic!("ALTER TABLE `{table}` targets a missing table"));
    assert!(
        !parsed.columns.iter().any(|c| c.name == column.name),
        "duplicate column `{table}.{}`",
        column.name
    );
    if primary {
        parsed.primary_key.push(column.name.clone());
        // A primary key column is NOT NULL by definition in both engines.
        column.nullable = false;
    }
    parsed.columns.push(column);
}

fn parse_table(dialect: Dialect, tokens: &[&str], schema: &mut Schema) {
    let mut at = 2;
    if word(tokens.get(at).copied(), "if") {
        at += 3;
    }
    let table = tokens[at].to_ascii_lowercase();
    let mut parsed = Table::default();
    for item in split(inner(tokens[at + 1]), |c| c == ',') {
        let tokens = tokenize(item);
        let Some(head) = tokens.first().map(|t| t.to_ascii_uppercase()) else {
            continue;
        };
        match head.as_str() {
            "CONSTRAINT" => match tokens[2].to_ascii_uppercase().as_str() {
                "UNIQUE" => register_index(schema, tokens[1], &table, tokens[3], true),
                "FOREIGN" => fk(schema, &table, tokens[4], tokens[6], &tokens[5..]),
                "PRIMARY" => parsed.primary_key = column_list(tokens[3]),
                "CHECK" => {}
                other => panic!("unsupported constraint `{other}` in `{table}`"),
            },
            "UNIQUE" if word(tokens.get(1).copied(), "key") => {
                register_index(schema, tokens[2], &table, tokens[3], true)
            }
            "KEY" if dialect == Dialect::MySql => {
                register_index(schema, tokens[1], &table, tokens[2], false)
            }
            "PRIMARY" => parsed.primary_key = column_list(tokens[2]),
            "FOREIGN" => fk(schema, &table, tokens[2], tokens[4], &tokens[3..]),
            _ => {
                let (column, primary) = parse_column(dialect, &tokens, &table, schema);
                if primary {
                    parsed.primary_key.push(column.name.clone());
                }
                parsed.columns.push(column);
            }
        }
    }
    // A primary key column is NOT NULL by definition in both engines.
    for name in &parsed.primary_key {
        if let Some(column) = parsed.columns.iter_mut().find(|c| &c.name == name) {
            column.nullable = false;
        }
    }
    let replaced = schema.tables.insert(table.clone(), parsed);
    assert!(replaced.is_none(), "duplicate table `{table}`");
}

fn parse_column(
    dialect: Dialect,
    tokens: &[&str],
    table: &str,
    schema: &mut Schema,
) -> (Column, bool) {
    let name = tokens[0].trim_matches('`').to_ascii_lowercase();
    let mut primary = false;
    let mut column = Column {
        name: name.clone(),
        ty: canonical_type(dialect, tokens[1]),
        nullable: true,
        default: None,
        collation: None,
    };

    let mut at = 2;
    while at < tokens.len() {
        match tokens[at].to_ascii_uppercase().as_str() {
            "NOT" if word(tokens.get(at + 1).copied(), "null") => {
                column.nullable = false;
                at += 2;
            }
            "PRIMARY" if word(tokens.get(at + 1).copied(), "key") => {
                primary = true;
                at += 2;
            }
            "DEFAULT" => {
                column.default = Some(canonical_default(tokens[at + 1]));
                at += 2;
            }
            "COLLATE" => {
                column.collation = Some(tokens[at + 1].to_ascii_lowercase());
                at += 2;
            }
            "REFERENCES" => {
                let (from, target) = (format!("({name})"), tokens[at + 1]);
                fk(schema, table, &from, target, &tokens[at..]);
                at += 5;
            }
            "ON" => at += 3,
            _ => at += 1,
        }
    }
    (column, primary)
}

fn parse_index(tokens: &[&str], mut at: usize, unique: bool, schema: &mut Schema) {
    if word(tokens.get(at).copied(), "if") {
        at += 3;
    }
    let name = tokens[at].to_ascii_lowercase();
    // Everything after `ON` is `table (columns)`, with or without a space before the group.
    let target = tokens[at + 2..].join(" ");
    let (table, columns) = target
        .split_once('(')
        .unwrap_or_else(|| panic!("index `{name}` has no column list: `{target}`"));

    let (columns, case_folded) = index_columns(columns.strip_suffix(')').unwrap_or(columns));
    insert_index(
        schema,
        &name,
        Index::new(table, columns, unique, case_folded),
    );
}

fn register_index(schema: &mut Schema, name: &str, table: &str, columns: &str, unique: bool) {
    let (columns, case_folded) = index_columns(unwrap_parens(columns));
    insert_index(
        schema,
        name,
        Index::new(table, columns, unique, case_folded),
    );
}

/// Index columns with expression parentheses and a wrapping `lower(...)` unwrapped to the bare
/// column, plus whether any part is a case-folding expression.
fn index_columns(definition: &str) -> (Vec<String>, bool) {
    let mut case_folded = false;
    let columns = split(definition, |c| c == ',')
        .into_iter()
        .map(|expression| {
            let bare = unwrap_parens(expression);
            let lowered = bare.to_ascii_lowercase();
            match lowered
                .strip_prefix("lower(")
                .and_then(|inner| inner.strip_suffix(')'))
            {
                Some(inner) => {
                    case_folded = true;
                    inner.to_string()
                }
                None => lowered,
            }
        })
        .collect();
    (columns, case_folded)
}

fn unwrap_parens(expression: &str) -> &str {
    let mut expression = expression.trim();
    while let Some(inner) = expression
        .strip_prefix('(')
        .and_then(|inner| inner.strip_suffix(')'))
    {
        expression = inner.trim();
    }
    expression
}

fn insert_index(schema: &mut Schema, name: &str, index: Index) {
    let replaced = schema.indexes.insert(name.to_ascii_lowercase(), index);
    assert!(replaced.is_none(), "duplicate index `{name}`");
}

fn fk(schema: &mut Schema, table: &str, from: &str, to: &str, tail: &[&str]) {
    let from = column_list(from)[0].clone();
    let (to_table, to_column) = split_qualified(to);
    let on_delete = delete_action(tail);
    schema.foreign_keys.insert(format!(
        "foreign key {table}.{from} -> {to_table}({to_column}) ON DELETE {on_delete}"
    ));
}

/// The whole action after `DELETE`, so `SET NULL` is not truncated to `SET`.
fn delete_action(tail: &[&str]) -> String {
    let at = tail
        .iter()
        .position(|token| token.eq_ignore_ascii_case("delete"));
    match at.and_then(|at| tail.get(at + 1..)) {
        Some(action) if !action.is_empty() => action.join(" ").to_ascii_uppercase(),
        _ => "NO ACTION".to_string(),
    }
}

// ── Comparison ───────────────────────────────────────────────────────────────

#[derive(Default)]
struct Report {
    problems: Vec<String>,
}

impl Report {
    fn diff(&mut self, subject: &str, field: &str, pg: &dyn Debug, my: &dyn Debug) {
        let (pg, my) = (format!("{pg:?}"), format!("{my:?}"));
        if pg != my {
            let message = format!("`{subject}` {field}: postgres {pg}, mysql {my}");
            self.problems.push(message);
        }
    }

    fn only(&mut self, subject: &str, tree: &str) {
        let message = format!("{subject} exists only in the {tree} tree");
        self.problems.push(message);
    }
}

fn compare(pg: &Schema, my: &Schema) -> Vec<String> {
    let mut report = Report::default();
    for name in pg.tables.keys().filter(|n| !my.tables.contains_key(*n)) {
        report.only(&format!("table `{name}`"), "postgres");
    }
    for name in my.tables.keys().filter(|n| !pg.tables.contains_key(*n)) {
        report.only(&format!("table `{name}`"), "mysql");
    }

    for (name, pg_table) in &pg.tables {
        let Some(my_table) = my.tables.get(name) else {
            continue;
        };
        let order = (column_names(pg_table), column_names(my_table));
        report.diff(name, "column order", &order.0, &order.1);
        for pg_col in &pg_table.columns {
            let Some(my_col) = find_column(my_table, &pg_col.name) else {
                continue;
            };
            let column = format!("{name}.{}", pg_col.name);
            report.diff(&column, "type", &pg_col.ty, &my_col.ty);
            report.diff(&column, "nullable", &pg_col.nullable, &my_col.nullable);
            if !defaults_agree(&pg_col.ty, &pg_col.default, &my_col.default) {
                report.diff(&column, "default", &pg_col.default, &my_col.default);
            }
        }
        let key = (&pg_table.primary_key, &my_table.primary_key);
        report.diff(name, "primary key", key.0, key.1);
    }

    for (name, pg_index) in &pg.indexes {
        let Some(my_index) = my.indexes.get(name) else {
            report.only(&format!("index `{name}`"), "postgres");
            continue;
        };
        report.diff(name, "target table", &pg_index.table, &my_index.table);
        report.diff(name, "columns", &pg_index.columns, &my_index.columns);
        report.diff(name, "unique", &pg_index.unique, &my_index.unique);
        report.diff(
            name,
            "case folded",
            &pg_index.case_folded,
            &my_index.case_folded,
        );
    }
    for name in my.indexes.keys().filter(|n| !pg.indexes.contains_key(*n)) {
        report.only(&format!("index `{name}`"), "mysql");
    }

    for (tree, mine, theirs) in [
        ("postgres", &pg.foreign_keys, &my.foreign_keys),
        ("mysql", &my.foreign_keys, &pg.foreign_keys),
    ] {
        for foreign_key in mine.difference(theirs) {
            report.only(foreign_key, tree);
        }
    }

    report.problems
}

fn find_column<'a>(table: &'a Table, name: &str) -> Option<&'a Column> {
    table.columns.iter().find(|column| column.name == name)
}

fn column_names(table: &Table) -> Vec<&str> {
    table.columns.iter().map(|c| c.name.as_str()).collect()
}

fn column_type<'a>(schema: &'a Schema, table: &str, column: &str) -> &'a str {
    let parsed = schema
        .tables
        .get(table)
        .unwrap_or_else(|| panic!("table `{table}` is missing"));
    find_column(parsed, column)
        .unwrap_or_else(|| panic!("column `{table}.{column}` is missing"))
        .ty
        .as_str()
}

/// Only divergence allowed: PostgreSQL mints the id server-side, MySQL takes the application's.
fn defaults_agree(ty: &str, pg: &Option<String>, my: &Option<String>) -> bool {
    pg == my || (ty == "uuid" && pg.as_deref() == Some("uuid") && my.is_none())
}

fn duplicate_shapes(schema: &Schema) -> Vec<String> {
    let mut seen: BTreeMap<(&str, &[String]), &str> = BTreeMap::new();
    let mut duplicates = Vec::new();
    for (name, index) in &schema.indexes {
        let shape = (index.table.as_str(), index.columns.as_slice());
        if let Some(previous) = seen.insert(shape, name) {
            duplicates.push(format!("`{previous}` and `{name}` index the same columns"));
        }
    }
    duplicates
}

// ── Scanning ─────────────────────────────────────────────────────────────────

fn strip_comments(source: &str) -> String {
    source
        .lines()
        .map(strip_comment)
        .collect::<Vec<_>>()
        .join("\n")
}

fn strip_comment(line: &str) -> &str {
    line.split_once("--").map_or(line, |(code, _)| code)
}

/// Splits `source` on `is_separator` at parenthesis depth zero, outside string literals and `$$`
/// bodies; parts are trimmed and empty ones dropped.
fn split(source: &str, is_separator: impl Fn(char) -> bool) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut depth = 0usize;
    let (mut quoted, mut dollar) = (false, false);
    let mut characters = source.char_indices().peekable();
    while let Some((at, character)) = characters.next() {
        if !quoted && character == '$' && characters.peek().is_some_and(|(_, next)| *next == '$') {
            dollar = !dollar;
            characters.next();
            continue;
        }
        if quoted || dollar {
            quoted &= character != '\'';
            continue;
        }
        match character {
            '\'' => quoted = true,
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ if depth == 0 && is_separator(character) => {
                push_part(&mut parts, &source[start..at]);
                start = at + character.len_utf8();
            }
            _ => {}
        }
    }
    push_part(&mut parts, &source[start..]);
    parts
}

fn push_part<'a>(parts: &mut Vec<&'a str>, part: &'a str) {
    parts.extend(Some(part.trim()).filter(|part| !part.is_empty()));
}

/// Splits on whitespace outside parentheses and string literals, so parenthesised groups stay whole.
fn tokenize(source: &str) -> Vec<&str> {
    split(source, char::is_whitespace)
}

fn word(token: Option<&str>, expected: &str) -> bool {
    token.is_some_and(|token| token.eq_ignore_ascii_case(expected))
}

fn inner(group: &str) -> &str {
    let trimmed = group.trim();
    let inner = trimmed.strip_prefix('(').and_then(|g| g.strip_suffix(')'));
    inner.unwrap_or_else(|| panic!("expected a parenthesised group, got `{trimmed}`"))
}

fn column_list(group: &str) -> Vec<String> {
    split(inner(group), |c| c == ',')
        .iter()
        .map(|column| column.to_ascii_lowercase())
        .collect()
}

fn split_qualified(reference: &str) -> (String, String) {
    let (table, columns) = reference
        .split_once('(')
        .unwrap_or_else(|| panic!("expected `table(column)`, got `{reference}`"));
    let table = table.trim().to_ascii_lowercase();
    (table, column_list(&format!("({columns}"))[0].clone())
}

fn canonical_type(dialect: Dialect, raw: &str) -> String {
    let upper = raw.to_ascii_uppercase();
    match upper.as_str() {
        "UUID" | "BINARY(16)" => "uuid",
        "TIMESTAMPTZ" | "TIMESTAMP WITH TIME ZONE" | "DATETIME(6)" => "timestamp",
        "BYTEA" => "bytes",
        "JSONB" | "JSON" => "json",
        "TEXT" => "text",
        "BOOLEAN" => "bool",
        "INT" | "INTEGER" => "int",
        _ if dialect == Dialect::MySql && upper.starts_with("VARBINARY(") => "bytes",
        _ => return upper.to_ascii_lowercase(),
    }
    .to_string()
}

fn canonical_default(raw: &str) -> String {
    match raw.to_ascii_uppercase().as_str() {
        "NOW()" | "CURRENT_TIMESTAMP" | "CURRENT_TIMESTAMP(6)" => "now",
        "GEN_RANDOM_UUID()" => "uuid",
        "FALSE" => "false",
        "TRUE" => "true",
        "'[]'" | "(JSON_ARRAY())" => "empty_array",
        _ => return raw.to_ascii_lowercase(),
    }
    .to_string()
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[test]
fn postgres_and_mysql_trees_are_in_parity() {
    let (pg, my) = &*TREES;
    let problems = compare(pg, my);
    let joined = problems.join("\n");
    assert!(problems.is_empty(), "trees disagree: {joined}");

    let declared: BTreeSet<&str> = DECLARED_TABLES.split_whitespace().collect();
    for (tree, schema) in [("postgres", pg), ("mysql", my)] {
        let tables: BTreeSet<&str> = schema.tables.keys().map(String::as_str).collect();
        assert_eq!(tables, declared, "{tree} table set");
        // Pins the parse itself: two empty models would also "agree".
        let columns = schema
            .tables
            .values()
            .map(|t| t.columns.len())
            .sum::<usize>();
        assert_eq!(schema.tables.len(), 11, "{tree} tables");
        assert_eq!(schema.indexes.len(), 23, "{tree} indexes");
        assert_eq!(schema.foreign_keys.len(), 7, "{tree} foreign keys");
        assert_eq!(columns, 62, "{tree} columns");
        // Pins the action parse: a swallowed action would also read as `NO ACTION`.
        assert!(
            schema
                .foreign_keys
                .iter()
                .any(|fk| fk.ends_with("ON DELETE CASCADE")),
            "{tree} foreign keys must record their CASCADE action"
        );
    }
}

#[test]
fn declared_type_equivalences_hold() {
    let (pg, my) = &*TREES;
    let pairs = [
        ("users", "id", "uuid"),
        ("sessions", "id", "uuid"),
        ("sessions", "created_at", "timestamp"),
        ("verification_tokens", "token_hash", "bytes"),
        ("verification_tokens", "expires_at", "timestamp"),
        ("email_outbox", "payload", "json"),
        ("totp_secrets", "encrypted_secret", "bytes"),
        ("totp_secrets", "backup_codes", "json"),
        ("totp_used_codes", "code_hash", "bytes"),
        ("users", "email_verified", "bool"),
    ];
    for (table, column, expected) in pairs {
        for (tree, schema) in [("postgres", pg), ("mysql", my)] {
            let actual = column_type(schema, table, column);
            assert_eq!(actual, expected, "{tree} {table}.{column}");
        }
    }
}

fn email_index(schema: &Schema) -> &Index {
    let index = schema.indexes.get("uq_users_email");
    index.expect("uq_users_email must exist")
}

#[test]
fn email_uniqueness_is_case_insensitive_and_accent_sensitive() {
    let (pg, my) = &*TREES;

    for schema in [pg, my] {
        assert!(email_index(schema).unique, "uq_users_email must be unique");
        assert_eq!(email_index(schema).columns, ["email"]);
        assert!(
            email_index(schema).case_folded,
            "both trees must index LOWER(email), so byte-wise equality folds case"
        );
    }

    let users = my.tables.get("users").expect("mysql users");
    let email = find_column(users, "email").expect("mysql users.email");
    let collation = email.collation.as_deref();
    assert_eq!(
        collation,
        Some("utf8mb4_0900_bin"),
        "mysql email collation must compare bytes, not UCA weights"
    );

    for (name, text) in &*MYSQL_FILES {
        let folded = text.contains("utf8mb4_0900_ai_ci") || text.contains("utf8mb4_0900_as_cs");
        assert!(
            !folded,
            "{name}: email collation must not fold accents or width"
        );
    }
}

/// The 32-byte token-hash CHECK must exist, and mirror, in both trees.
#[test]
fn token_hash_length_checks_are_mirrored() {
    let expected = [
        ("verification_tokens", "chk_vt_token_hash_len", "token_hash"),
        (
            "password_reset_tokens",
            "chk_prt_token_hash_len",
            "token_hash",
        ),
        (
            "totp_used_codes",
            "chk_totp_used_codes_hash_len",
            "code_hash",
        ),
        (
            "two_factor_tokens",
            "chk_two_factor_tokens_hash_len",
            "token_hash",
        ),
    ];
    for (table, constraint, column) in expected {
        let declaration = format!("CONSTRAINT {constraint} CHECK (OCTET_LENGTH({column}) = 32)")
            .to_ascii_uppercase();
        for (tree, files) in [("postgres", &*PG_FILES), ("mysql", &*MYSQL_FILES)] {
            let present = files
                .iter()
                .any(|(_, text)| text.to_ascii_uppercase().contains(&declaration));
            assert!(present, "{tree} `{table}` is missing `{declaration}`");
        }
    }
}

#[test]
fn session_token_hash_is_varchar_64_on_both_engines() {
    let (pg, my) = &*TREES;
    for (tree, schema) in [("postgres", pg), ("mysql", my)] {
        let actual = column_type(schema, "sessions", "token_hash");
        assert_eq!(actual, "varchar(64)", "{tree} sessions.token_hash");
    }
}

/// Both token tables are reaped on `expires_at` alone every worker tick; without
/// an index on that column each tick is a sequential scan on both SQL backends.
#[test]
fn token_tables_index_their_expiry_column() {
    let (pg, my) = &*TREES;
    for table in ["verification_tokens", "password_reset_tokens"] {
        for (tree, schema) in [("postgres", pg), ("mysql", my)] {
            let indexed = schema
                .indexes
                .values()
                .any(|index| index.table == table && index.columns == ["expires_at"]);
            assert!(indexed, "{tree} `{table}` is missing an expires_at index");
        }
    }
}

#[test]
fn every_table_and_index_is_guarded() {
    for (name, text) in &*PG_FILES {
        assert_eq!(unguarded_tables(text), 0, "{name}: unguarded CREATE TABLE");
        assert_eq!(unguarded_indexes(text), 0, "{name}: unguarded index");
    }
    for (name, text) in &*MYSQL_FILES {
        let standalone = count(text, "CREATE INDEX") + count(text, "CREATE UNIQUE INDEX");
        assert_eq!(standalone, 0, "{name}: indexes belong in the table body");
        assert_eq!(unguarded_tables(text), 0, "{name}: unguarded CREATE TABLE");
    }
}

fn unguarded_tables(text: &str) -> usize {
    count(text, "CREATE TABLE") - count(text, "CREATE TABLE IF NOT EXISTS")
}

fn unguarded_indexes(text: &str) -> usize {
    let statements = count(text, "CREATE INDEX") + count(text, "CREATE UNIQUE INDEX");
    statements - count(text, "INDEX IF NOT EXISTS")
}

fn count(haystack: &str, needle: &str) -> usize {
    haystack.matches(needle).count()
}

#[test]
fn no_migration_carries_a_rollback_script() {
    for (name, text) in PG_FILES.iter().chain(MYSQL_FILES.iter()) {
        let upper = text.to_ascii_uppercase();
        let rollback = upper.contains("DOWN MIGRATION") || upper.contains("ROLLBACK");
        assert!(!rollback, "{name}: migrations are forward-only");
        let dropped = upper.contains("DROP TABLE") || upper.contains("DROP INDEX");
        assert!(!dropped, "{name}: no rollback statements may remain");
    }
}

#[test]
fn no_tree_carries_two_indexes_with_the_same_shape() {
    let (pg, my) = &*TREES;
    for (tree, schema) in [("postgres", pg), ("mysql", my)] {
        let duplicates = duplicate_shapes(schema);
        assert!(
            duplicates.is_empty(),
            "{tree} redundant indexes: {duplicates:?}"
        );
    }
}

#[test]
fn comparator_rejects_an_index_that_exists_in_one_tree_only() {
    let postgres_sql =
        "CREATE TABLE IF NOT EXISTS t (id UUID PRIMARY KEY DEFAULT gen_random_uuid());
        CREATE INDEX IF NOT EXISTS idx_shared ON t (id);
        CREATE INDEX IF NOT EXISTS idx_postgres_only ON t (id);";
    let mysql_sql =
        "CREATE TABLE IF NOT EXISTS t (id BINARY(16) NOT NULL PRIMARY KEY, KEY idx_shared (id))";
    let postgres = parse(Dialect::Postgres, &[postgres_sql]);
    let mysql = parse(Dialect::MySql, &[mysql_sql]);
    let problems = compare(&postgres, &mysql);
    let named = problems.iter().any(|p| p.contains("idx_postgres_only"));
    assert!(named, "one-sided index must fail loudly: {problems:?}");
}

#[test]
fn comparator_rejects_an_alter_added_primary_key_in_one_tree_only() {
    let postgres_sql = "CREATE TABLE IF NOT EXISTS t (id UUID);
        ALTER TABLE t ADD COLUMN tenant_id UUID PRIMARY KEY;";
    let mysql_sql = "CREATE TABLE IF NOT EXISTS t (id BINARY(16))";
    let postgres = parse(Dialect::Postgres, &[postgres_sql]);
    let mysql = parse(Dialect::MySql, &[mysql_sql]);
    let problems = compare(&postgres, &mysql);
    let named = problems.iter().any(|p| p.contains("primary key"));
    assert!(
        named,
        "ALTER-added primary key in one tree only must mismatch: {problems:?}"
    );
}

#[test]
fn comparator_rejects_a_different_on_delete_action() {
    let postgres_sql = "CREATE TABLE IF NOT EXISTS t (id UUID PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS c (id UUID PRIMARY KEY, t_id UUID REFERENCES t(id) ON DELETE SET NULL);";
    let mysql_sql = "CREATE TABLE IF NOT EXISTS t (id BINARY(16) NOT NULL PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS c (id BINARY(16) NOT NULL PRIMARY KEY,
            CONSTRAINT fk_c FOREIGN KEY (t_id) REFERENCES t(id) ON DELETE SET DEFAULT)";
    let postgres = parse(Dialect::Postgres, &[postgres_sql]);
    let mysql = parse(Dialect::MySql, &[mysql_sql]);
    let problems = compare(&postgres, &mysql);
    let set_null = problems.iter().any(|p| p.contains("ON DELETE SET NULL"));
    let set_default = problems.iter().any(|p| p.contains("ON DELETE SET DEFAULT"));
    assert!(
        set_null && set_default,
        "both actions must be compared in full, not just their first token: {problems:?}"
    );
}

#[test]
fn comparator_rejects_two_indexes_with_the_same_shape() {
    let sql = "CREATE TABLE IF NOT EXISTS t (
                   id UUID PRIMARY KEY,
                   CONSTRAINT uq_t_id UNIQUE (id)
               );
               CREATE INDEX IF NOT EXISTS idx_t_id ON t (id);";
    let duplicates = duplicate_shapes(&parse(Dialect::Postgres, &[sql]));
    assert_eq!(
        duplicates.len(),
        1,
        "duplicate index shapes: {duplicates:?}"
    );
}

#[test]
fn discovery_matches_directory_listing() {
    for (subdir, files) in [("", &*PG_FILES), ("mysql", &*MYSQL_FILES)] {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("migrations")
            .join(subdir);
        let mut listed = Vec::new();
        let entries = std::fs::read_dir(&dir).expect("migration dir");
        for entry in entries {
            let path = entry.expect("dir entry").path();
            let is_sql = path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("sql"));
            if is_sql && path.is_file() {
                listed.push(
                    path.file_name()
                        .expect("file name")
                        .to_string_lossy()
                        .into_owned(),
                );
            }
        }
        listed.sort();
        let discovered: Vec<&str> = files.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(discovered, listed, "discovery for `{subdir}`");
    }
}

#[test]
fn comparator_names_a_postgres_only_alter_column_and_index() {
    let postgres_sql = "CREATE TABLE IF NOT EXISTS t (id UUID PRIMARY KEY);
        ALTER TABLE t ADD COLUMN extra TEXT;
        CREATE INDEX IF NOT EXISTS idx_extra ON t (extra);";
    let mysql_sql = "CREATE TABLE IF NOT EXISTS t (id BINARY(16) NOT NULL PRIMARY KEY)";
    let postgres = parse(Dialect::Postgres, &[postgres_sql]);
    let mysql = parse(Dialect::MySql, &[mysql_sql]);
    let problems = compare(&postgres, &mysql);
    let column_named = problems.iter().any(|p| p.contains("extra"));
    let index_named = problems.iter().any(|p| p.contains("idx_extra"));
    assert!(
        column_named && index_named,
        "one-sided ALTER column and index must be named: {problems:?}"
    );
}

#[test]
fn comparator_names_a_mysql_only_alter_column_and_index() {
    let postgres_sql = "CREATE TABLE IF NOT EXISTS t (id UUID PRIMARY KEY);";
    let mysql_sql = "CREATE TABLE IF NOT EXISTS t (id BINARY(16) NOT NULL PRIMARY KEY);
         ALTER TABLE t ADD COLUMN extra TEXT, ADD INDEX idx_extra (extra);";
    let postgres = parse(Dialect::Postgres, &[postgres_sql]);
    let mysql = parse(Dialect::MySql, &[mysql_sql]);
    let problems = compare(&postgres, &mysql);
    let column_named = problems.iter().any(|p| p.contains("extra"));
    let index_named = problems.iter().any(|p| p.contains("idx_extra"));
    assert!(
        column_named && index_named,
        "one-sided ALTER column and index must be named: {problems:?}"
    );
}

#[test]
fn alter_add_column_matches_across_dialect_shapes() {
    let postgres_sql = "CREATE TABLE IF NOT EXISTS t (id UUID PRIMARY KEY);
        ALTER TABLE t ADD COLUMN extra TEXT;
        CREATE INDEX IF NOT EXISTS idx_extra ON t (extra);";
    let mysql_sql = "CREATE TABLE IF NOT EXISTS t (id BINARY(16) NOT NULL PRIMARY KEY);
         ALTER TABLE t ADD COLUMN extra TEXT, ADD INDEX idx_extra (extra);";
    let postgres = parse(Dialect::Postgres, &[postgres_sql]);
    let mysql = parse(Dialect::MySql, &[mysql_sql]);
    let problems = compare(&postgres, &mysql);
    assert!(problems.is_empty(), "ALTER shapes must agree: {problems:?}");
}

#[test]
#[should_panic(expected = "missing table")]
fn alter_on_a_missing_table_panics() {
    let sql = "ALTER TABLE ghost ADD COLUMN extra TEXT;";
    parse(Dialect::Postgres, &[sql]);
}
