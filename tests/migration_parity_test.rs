//! Static parity between the PostgreSQL and MySQL migration trees.
//!
//! Runs without a database: every migration file is compiled in, parsed into one schema model,
//! and compared. Neither tree may hold an object the other lacks.
//!
//! Declared representation boundaries — mapped, not asserted equal, because the engines cannot
//! express them identically: `UUID ≡ BINARY(16)`, `TIMESTAMPTZ ≡ DATETIME(6)`,
//! `BYTEA ≡ VARBINARY(n)`, `JSONB ≡ JSON`, and server-minted PostgreSQL ids
//! (`gen_random_uuid()`) vs application-supplied MySQL ids. MySQL's UCA collation also treats
//! canonically-equivalent accents as one email while PostgreSQL compares lowercased bytes; that
//! residual is documented in the DB-2 decision and is not asserted here.

use std::collections::{BTreeMap, BTreeSet};

const PG_FILES: [(&str, &str); 7] = [
    (
        "20240101000000_create_users.sql",
        include_str!("../migrations/20240101000000_create_users.sql"),
    ),
    (
        "20240101000001_create_sessions.sql",
        include_str!("../migrations/20240101000001_create_sessions.sql"),
    ),
    (
        "20240101000002_create_verification_tokens.sql",
        include_str!("../migrations/20240101000002_create_verification_tokens.sql"),
    ),
    (
        "20240101000003_create_password_reset_tokens.sql",
        include_str!("../migrations/20240101000003_create_password_reset_tokens.sql"),
    ),
    (
        "20240101000005_create_email_outbox.sql",
        include_str!("../migrations/20240101000005_create_email_outbox.sql"),
    ),
    (
        "20240101000007_create_oauth_accounts.sql",
        include_str!("../migrations/20240101000007_create_oauth_accounts.sql"),
    ),
    (
        "20240101000008_create_totp.sql",
        include_str!("../migrations/20240101000008_create_totp.sql"),
    ),
];

const MYSQL_FILES: [(&str, &str); 6] = [
    (
        "20240101000000_create_users.sql",
        include_str!("../migrations/mysql/20240101000000_create_users.sql"),
    ),
    (
        "20240101000001_create_sessions.sql",
        include_str!("../migrations/mysql/20240101000001_create_sessions.sql"),
    ),
    (
        "20240101000002_create_tokens.sql",
        include_str!("../migrations/mysql/20240101000002_create_tokens.sql"),
    ),
    (
        "20240101000003_create_email_outbox.sql",
        include_str!("../migrations/mysql/20240101000003_create_email_outbox.sql"),
    ),
    (
        "20240101000004_create_oauth_accounts.sql",
        include_str!("../migrations/mysql/20240101000004_create_oauth_accounts.sql"),
    ),
    (
        "20240101000005_create_totp.sql",
        include_str!("../migrations/mysql/20240101000005_create_totp.sql"),
    ),
];

const DECLARED_TABLES: [&str; 9] = [
    "users",
    "sessions",
    "verification_tokens",
    "password_reset_tokens",
    "email_outbox",
    "oauth_accounts",
    "totp_secrets",
    "totp_used_codes",
    "two_factor_tokens",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Dialect {
    Postgres,
    MySql,
}

#[derive(Debug, Default)]
struct Schema {
    tables: BTreeMap<String, Table>,
    indexes: BTreeMap<String, Index>,
    foreign_keys: BTreeSet<ForeignKey>,
}

#[derive(Debug, Default)]
struct Table {
    columns: Vec<Column>,
    primary_key: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
struct Column {
    name: String,
    ty: String,
    nullable: bool,
    default: Option<String>,
    collation: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
struct Index {
    table: String,
    columns: Vec<String>,
    unique: bool,
    /// The index is built on an expression (`LOWER(email)`), not the bare column.
    case_folded: bool,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ForeignKey {
    from_table: String,
    from_column: String,
    to_table: String,
    to_column: String,
    on_delete: String,
}

// ─────────────────────────────────────────────────────────────────────────────
// Parser
// ─────────────────────────────────────────────────────────────────────────────

fn parse_tree(dialect: Dialect, files: &[(&str, &str)]) -> Schema {
    parse_sources(
        dialect,
        &files.iter().map(|(_, text)| *text).collect::<Vec<_>>(),
    )
}

fn parse_sources(dialect: Dialect, sources: &[&str]) -> Schema {
    let mut schema = Schema::default();
    for source in sources {
        for statement in split_statements(&strip_comments(source)) {
            let tokens = tokenize(&statement);
            let Some(head) = tokens.first() else {
                continue;
            };
            if !head.eq_ignore_ascii_case("create") {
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

fn parse_table(dialect: Dialect, tokens: &[String], schema: &mut Schema) {
    let mut cursor = 2;
    if tokens
        .get(cursor)
        .is_some_and(|t| t.eq_ignore_ascii_case("if"))
    {
        cursor += 3;
    }
    let table_name = tokens[cursor].to_ascii_lowercase();
    let body = inner(&tokens[cursor + 1]);

    let mut table = Table::default();
    for item in split_top_level(&body) {
        let tokens = tokenize(&item);
        let Some(head) = tokens.first() else {
            continue;
        };
        let head = head.to_ascii_uppercase();
        match head.as_str() {
            "CONSTRAINT" => {
                let constraint = tokens[1].to_ascii_lowercase();
                match tokens[2].to_ascii_uppercase().as_str() {
                    "UNIQUE" => {
                        register_index(schema, constraint, &table_name, &tokens[3], true);
                    }
                    "FOREIGN" => register_foreign_key(
                        schema,
                        &table_name,
                        &tokens[4],
                        &tokens[6],
                        tokens.get(9).map(String::as_str),
                    ),
                    "PRIMARY" => table.primary_key = column_list(&tokens[3]),
                    "CHECK" => {}
                    other => panic!("unsupported constraint `{other}` in `{table_name}`"),
                }
            }
            "UNIQUE" if tokens.get(1).is_some_and(|t| t.eq_ignore_ascii_case("key")) => {
                let index = tokens[2].to_ascii_lowercase();
                register_index(schema, index, &table_name, &tokens[3], true);
            }
            "KEY" => {
                let index = tokens[1].to_ascii_lowercase();
                register_index(schema, index, &table_name, &tokens[2], false);
            }
            "PRIMARY" => table.primary_key = column_list(&tokens[2]),
            "FOREIGN" => register_foreign_key(
                schema,
                &table_name,
                &tokens[2],
                &tokens[4],
                tokens.get(7).map(String::as_str),
            ),
            _ => {
                let (column, primary) = parse_column(dialect, &tokens, &table_name, schema);
                if primary {
                    table.primary_key.push(column.name.clone());
                }
                table.columns.push(column);
            }
        }
    }
    // A primary key column is NOT NULL by definition in both engines.
    for name in &table.primary_key {
        if let Some(column) = table.columns.iter_mut().find(|column| &column.name == name) {
            column.nullable = false;
        }
    }
    assert!(
        schema.tables.insert(table_name.clone(), table).is_none(),
        "table `{table_name}` is declared more than once"
    );
}

fn parse_column(
    dialect: Dialect,
    tokens: &[String],
    table: &str,
    schema: &mut Schema,
) -> (Column, bool) {
    let name = tokens[0].to_ascii_lowercase();
    let mut primary = false;
    let mut column = Column {
        name: name.clone(),
        ty: canonical_type(dialect, &tokens[1]),
        nullable: true,
        default: None,
        collation: None,
    };

    let mut cursor = 2;
    while cursor < tokens.len() {
        let attribute = tokens[cursor].to_ascii_uppercase();
        match attribute.as_str() {
            "NOT"
                if tokens
                    .get(cursor + 1)
                    .is_some_and(|t| t.eq_ignore_ascii_case("null")) =>
            {
                column.nullable = false;
                cursor += 2;
            }
            "PRIMARY"
                if tokens
                    .get(cursor + 1)
                    .is_some_and(|t| t.eq_ignore_ascii_case("key")) =>
            {
                primary = true;
                cursor += 2;
            }
            "DEFAULT" => {
                column.default = Some(canonical_default(&tokens[cursor + 1]));
                cursor += 2;
            }
            "COLLATE" => {
                column.collation = Some(tokens[cursor + 1].to_ascii_lowercase());
                cursor += 2;
            }
            "REFERENCES" => {
                register_foreign_key(
                    schema,
                    table,
                    &format!("({name})"),
                    &tokens[cursor + 1],
                    tokens.get(cursor + 4).map(String::as_str),
                );
                cursor += 5;
            }
            "ON" => cursor += 3,
            _ => cursor += 1,
        }
    }
    (column, primary)
}

fn parse_index(tokens: &[String], mut cursor: usize, unique: bool, schema: &mut Schema) {
    if tokens
        .get(cursor)
        .is_some_and(|t| t.eq_ignore_ascii_case("if"))
    {
        cursor += 3;
    }
    let name = tokens[cursor].to_ascii_lowercase();
    // Everything after `ON` is `table (columns)`, with or without a space before the group.
    let target = tokens[cursor + 2..].join(" ");
    let (table, columns) = target
        .split_once('(')
        .unwrap_or_else(|| panic!("index `{name}` has no column list: `{target}`"));
    let table = table.trim().to_ascii_lowercase();

    let mut index_columns = Vec::new();
    let mut case_folded = false;
    for expression in column_list(&format!("({columns}")) {
        match expression
            .strip_prefix("lower(")
            .and_then(|inner| inner.strip_suffix(')'))
        {
            Some(inner) => {
                case_folded = true;
                index_columns.push(inner.trim().to_ascii_lowercase());
            }
            None => index_columns.push(expression),
        }
    }
    let index = Index {
        table,
        columns: index_columns,
        unique,
        case_folded,
    };
    assert!(
        schema.indexes.insert(name.clone(), index).is_none(),
        "index `{name}` is declared more than once"
    );
}

fn register_index(schema: &mut Schema, name: String, table: &str, columns: &str, unique: bool) {
    let index = Index {
        table: table.to_string(),
        columns: column_list(columns),
        unique,
        case_folded: false,
    };
    assert!(
        schema.indexes.insert(name.clone(), index).is_none(),
        "index `{name}` is declared more than once"
    );
}

fn register_foreign_key(
    schema: &mut Schema,
    table: &str,
    from: &str,
    to: &str,
    on_delete: Option<&str>,
) {
    let (to_table, to_column) = split_qualified(to);
    schema.foreign_keys.insert(ForeignKey {
        from_table: table.to_string(),
        from_column: column_list(from)[0].clone(),
        to_table,
        to_column,
        on_delete: on_delete.unwrap_or("NO ACTION").to_ascii_uppercase(),
    });
}

// ─────────────────────────────────────────────────────────────────────────────
// Comparison
// ─────────────────────────────────────────────────────────────────────────────

fn compare(postgres: &Schema, mysql: &Schema) -> Vec<String> {
    let mut problems = Vec::new();

    for name in postgres.tables.keys() {
        if !mysql.tables.contains_key(name) {
            problems.push(format!("table `{name}` exists only in the postgres tree"));
        }
    }
    for name in mysql.tables.keys() {
        if !postgres.tables.contains_key(name) {
            problems.push(format!("table `{name}` exists only in the mysql tree"));
        }
    }

    for (name, expected) in &postgres.tables {
        let Some(actual) = mysql.tables.get(name) else {
            continue;
        };
        let expected_order: Vec<&str> = expected
            .columns
            .iter()
            .map(|column| column.name.as_str())
            .collect();
        let actual_order: Vec<&str> = actual
            .columns
            .iter()
            .map(|column| column.name.as_str())
            .collect();
        if expected_order != actual_order {
            problems.push(format!(
                "`{name}` columns differ: postgres {expected_order:?}, mysql {actual_order:?}"
            ));
        }

        for expected_column in &expected.columns {
            let Some(actual_column) = actual
                .columns
                .iter()
                .find(|column| column.name == expected_column.name)
            else {
                continue;
            };
            let column = format!("{name}.{}", expected_column.name);
            if expected_column.ty != actual_column.ty {
                problems.push(format!(
                    "`{column}` type differs: postgres {}, mysql {}",
                    expected_column.ty, actual_column.ty
                ));
            }
            if expected_column.nullable != actual_column.nullable {
                problems.push(format!(
                    "`{column}` nullability differs: postgres {}, mysql {}",
                    expected_column.nullable, actual_column.nullable
                ));
            }
            if !defaults_agree(
                &expected_column.ty,
                &expected_column.default,
                &actual_column.default,
            ) {
                problems.push(format!(
                    "`{column}` default differs: postgres {:?}, mysql {:?}",
                    expected_column.default, actual_column.default
                ));
            }
        }

        if expected.primary_key != actual.primary_key {
            problems.push(format!(
                "`{name}` primary key differs: postgres {:?}, mysql {:?}",
                expected.primary_key, actual.primary_key
            ));
        }
    }

    for (name, expected) in &postgres.indexes {
        match mysql.indexes.get(name) {
            None => problems.push(format!("index `{name}` exists only in the postgres tree")),
            Some(actual) => {
                if expected.table != actual.table {
                    problems.push(format!(
                        "index `{name}` targets {} on postgres and {} on mysql",
                        expected.table, actual.table
                    ));
                }
                if expected.columns != actual.columns {
                    problems.push(format!(
                        "index `{name}` columns differ: postgres {:?}, mysql {:?}",
                        expected.columns, actual.columns
                    ));
                }
                if expected.unique != actual.unique {
                    problems.push(format!(
                        "index `{name}` uniqueness differs: postgres {}, mysql {}",
                        expected.unique, actual.unique
                    ));
                }
            }
        }
    }
    for name in mysql.indexes.keys() {
        if !postgres.indexes.contains_key(name) {
            problems.push(format!("index `{name}` exists only in the mysql tree"));
        }
    }

    for foreign_key in postgres.foreign_keys.difference(&mysql.foreign_keys) {
        problems.push(format!(
            "foreign key {}.{} -> {}({}) ON DELETE {} exists only in the postgres tree",
            foreign_key.from_table,
            foreign_key.from_column,
            foreign_key.to_table,
            foreign_key.to_column,
            foreign_key.on_delete
        ));
    }
    for foreign_key in mysql.foreign_keys.difference(&postgres.foreign_keys) {
        problems.push(format!(
            "foreign key {}.{} -> {}({}) ON DELETE {} exists only in the mysql tree",
            foreign_key.from_table,
            foreign_key.from_column,
            foreign_key.to_table,
            foreign_key.to_column,
            foreign_key.on_delete
        ));
    }

    problems
}

/// The only permitted default divergence: PostgreSQL mints the row id server-side, MySQL takes
/// the id the application supplies, so those columns carry no default there.
fn defaults_agree(ty: &str, postgres: &Option<String>, mysql: &Option<String>) -> bool {
    postgres == mysql || (ty == "uuid" && postgres.as_deref() == Some("uuid") && mysql.is_none())
}

fn duplicate_shapes(schema: &Schema) -> Vec<String> {
    let mut seen: BTreeMap<(String, Vec<String>), &str> = BTreeMap::new();
    let mut duplicates = Vec::new();
    for (name, index) in &schema.indexes {
        let shape = (index.table.clone(), index.columns.clone());
        if let Some(previous) = seen.insert(shape, name.as_str()) {
            duplicates.push(format!("`{previous}` and `{name}` index the same columns"));
        }
    }
    duplicates
}

// ─────────────────────────────────────────────────────────────────────────────
// Tokenising helpers
// ─────────────────────────────────────────────────────────────────────────────

fn strip_comments(source: &str) -> String {
    source
        .lines()
        .map(|line| match line.find("--") {
            Some(offset) => &line[..offset],
            None => line,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn split_statements(source: &str) -> Vec<String> {
    let mut statements = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut dollar_quoted = false;
    let characters: Vec<char> = source.chars().collect();
    let mut cursor = 0;
    while cursor < characters.len() {
        let character = characters[cursor];
        if !quoted && character == '$' && characters.get(cursor + 1) == Some(&'$') {
            dollar_quoted = !dollar_quoted;
            current.push_str("$$");
            cursor += 2;
            continue;
        }
        if !dollar_quoted {
            if character == '\'' {
                quoted = !quoted;
            } else if character == ';' && !quoted {
                statements.push(current.trim().to_string());
                current.clear();
                cursor += 1;
                continue;
            }
        }
        current.push(character);
        cursor += 1;
    }
    let tail = current.trim();
    if !tail.is_empty() {
        statements.push(tail.to_string());
    }
    statements
}

/// Splits on whitespace outside parentheses and string literals, so a parenthesised group stays
/// one token even when it contains spaces.
fn tokenize(source: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut depth = 0usize;
    let mut quoted = false;
    for character in source.chars() {
        if character == '\'' {
            quoted = !quoted;
            current.push(character);
            continue;
        }
        if quoted {
            current.push(character);
            continue;
        }
        match character {
            '(' => {
                depth += 1;
                current.push(character);
            }
            ')' => {
                depth = depth.saturating_sub(1);
                current.push(character);
            }
            character if character.is_whitespace() && depth == 0 => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            character => current.push(character),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn split_top_level(body: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut depth = 0usize;
    let mut quoted = false;
    for character in body.chars() {
        if character == '\'' {
            quoted = !quoted;
            current.push(character);
            continue;
        }
        if quoted {
            current.push(character);
            continue;
        }
        match character {
            '(' => {
                depth += 1;
                current.push(character);
            }
            ')' => {
                depth = depth.saturating_sub(1);
                current.push(character);
            }
            ',' if depth == 0 => {
                parts.push(current.trim().to_string());
                current.clear();
            }
            character => current.push(character),
        }
    }
    let tail = current.trim();
    if !tail.is_empty() {
        parts.push(tail.to_string());
    }
    parts
}

fn inner(group: &str) -> String {
    let trimmed = group.trim();
    assert!(
        trimmed.starts_with('(') && trimmed.ends_with(')'),
        "expected a parenthesised group, got `{trimmed}`"
    );
    trimmed[1..trimmed.len() - 1].to_string()
}

fn column_list(group: &str) -> Vec<String> {
    split_top_level(&inner(group))
        .iter()
        .map(|column| column.to_ascii_lowercase())
        .collect()
}

fn split_qualified(reference: &str) -> (String, String) {
    let (table, columns) = reference
        .split_once('(')
        .unwrap_or_else(|| panic!("expected `table(column)`, got `{reference}`"));
    (
        table.trim().to_ascii_lowercase(),
        column_list(&format!("({columns}"))[0].clone(),
    )
}

fn canonical_type(dialect: Dialect, raw: &str) -> String {
    let upper = raw.to_ascii_uppercase();
    match dialect {
        Dialect::Postgres => match upper.as_str() {
            "UUID" => "uuid".to_string(),
            "TIMESTAMPTZ" | "TIMESTAMP WITH TIME ZONE" => "timestamp".to_string(),
            "BYTEA" => "bytes".to_string(),
            "JSONB" => "json".to_string(),
            "TEXT" => "text".to_string(),
            "BOOLEAN" => "bool".to_string(),
            "INT" | "INTEGER" => "int".to_string(),
            _ => upper.to_ascii_lowercase(),
        },
        Dialect::MySql => match upper.as_str() {
            "BINARY(16)" => "uuid".to_string(),
            "DATETIME(6)" => "timestamp".to_string(),
            "TEXT" => "text".to_string(),
            "JSON" => "json".to_string(),
            "BOOLEAN" => "bool".to_string(),
            "INT" => "int".to_string(),
            _ if upper.starts_with("VARBINARY(") => "bytes".to_string(),
            _ => upper.to_ascii_lowercase(),
        },
    }
}

fn canonical_default(raw: &str) -> String {
    match raw.to_ascii_uppercase().as_str() {
        "NOW()" | "CURRENT_TIMESTAMP" | "CURRENT_TIMESTAMP(6)" => "now".to_string(),
        "GEN_RANDOM_UUID()" => "uuid".to_string(),
        "FALSE" => "false".to_string(),
        "TRUE" => "true".to_string(),
        "'[]'" | "(JSON_ARRAY())" => "empty_array".to_string(),
        _ => raw.to_ascii_lowercase(),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn postgres_and_mysql_trees_are_in_parity() {
    let postgres = parse_tree(Dialect::Postgres, &PG_FILES);
    let mysql = parse_tree(Dialect::MySql, &MYSQL_FILES);
    let problems = compare(&postgres, &mysql);
    assert!(
        problems.is_empty(),
        "migration trees disagree:\n{}",
        problems.join("\n")
    );

    let declared: BTreeSet<&str> = DECLARED_TABLES.into_iter().collect();
    let parsed: BTreeSet<&str> = postgres.tables.keys().map(String::as_str).collect();
    assert_eq!(
        parsed, declared,
        "the parsed table set is not the declared one"
    );
    assert_eq!(
        mysql
            .tables
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        declared
    );

    // Pins the parse itself: two empty models would also "agree".
    for schema in [&postgres, &mysql] {
        assert_eq!(schema.tables.len(), 9, "tables");
        assert_eq!(schema.indexes.len(), 17, "indexes");
        assert_eq!(schema.foreign_keys.len(), 7, "foreign keys");
        assert_eq!(
            schema
                .tables
                .values()
                .map(|table| table.columns.len())
                .sum::<usize>(),
            55,
            "columns"
        );
    }
}

#[test]
fn declared_type_equivalences_hold() {
    let postgres = parse_tree(Dialect::Postgres, &PG_FILES);
    let mysql = parse_tree(Dialect::MySql, &MYSQL_FILES);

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
        assert_eq!(
            column_type(&postgres, table, column),
            expected,
            "postgres {table}.{column}"
        );
        assert_eq!(
            column_type(&mysql, table, column),
            expected,
            "mysql {table}.{column}"
        );
    }
}

#[test]
fn email_uniqueness_is_case_insensitive_and_accent_sensitive() {
    let postgres = parse_tree(Dialect::Postgres, &PG_FILES);
    let mysql = parse_tree(Dialect::MySql, &MYSQL_FILES);

    let index = postgres
        .indexes
        .get("uq_users_email")
        .expect("postgres must carry uq_users_email");
    assert!(index.unique, "uq_users_email must be unique");
    assert_eq!(index.columns, ["email"]);
    assert!(
        index.case_folded,
        "the postgres index must be built on LOWER(email), so byte-wise equality folds case"
    );

    let email = mysql
        .tables
        .get("users")
        .and_then(|table| table.columns.iter().find(|column| column.name == "email"))
        .expect("mysql users.email");
    assert_eq!(
        email.collation.as_deref(),
        Some("utf8mb4_0900_as_ci"),
        "mysql email must be accent-sensitive and case-insensitive"
    );

    let mysql_index = mysql
        .indexes
        .get("uq_users_email")
        .expect("mysql must carry uq_users_email");
    assert!(mysql_index.unique);
    assert_eq!(mysql_index.columns, ["email"]);
    assert!(
        !mysql_index.case_folded,
        "mysql folds through the column collation, not a functional index"
    );

    for (name, text) in MYSQL_FILES {
        assert!(
            !text.contains("utf8mb4_0900_ai_ci") && !text.contains("utf8mb4_0900_as_cs"),
            "{name}: an accent-insensitive or case-sensitive collation breaks the uniqueness rule"
        );
    }
}

#[test]
fn session_token_hash_is_varchar_64_on_both_engines() {
    let postgres = parse_tree(Dialect::Postgres, &PG_FILES);
    let mysql = parse_tree(Dialect::MySql, &MYSQL_FILES);
    assert_eq!(
        column_type(&postgres, "sessions", "token_hash"),
        "varchar(64)"
    );
    assert_eq!(column_type(&mysql, "sessions", "token_hash"), "varchar(64)");
}

#[test]
fn every_table_and_index_is_guarded() {
    for (name, text) in PG_FILES {
        let statements = text.matches("CREATE TABLE").count();
        let guarded = text.matches("CREATE TABLE IF NOT EXISTS").count();
        assert_eq!(
            statements, guarded,
            "{name}: every CREATE TABLE needs IF NOT EXISTS"
        );

        let indexes =
            text.matches("CREATE INDEX").count() + text.matches("CREATE UNIQUE INDEX").count();
        let guarded_indexes = text.matches("INDEX IF NOT EXISTS").count();
        assert_eq!(
            indexes, guarded_indexes,
            "{name}: every index needs IF NOT EXISTS"
        );
    }

    for (name, text) in MYSQL_FILES {
        assert!(
            !text.contains("CREATE INDEX") && !text.contains("CREATE UNIQUE INDEX"),
            "{name}: mysql has no CREATE INDEX IF NOT EXISTS, so indexes belong in the table body"
        );
        let statements = text.matches("CREATE TABLE").count();
        let guarded = text.matches("CREATE TABLE IF NOT EXISTS").count();
        assert_eq!(
            statements, guarded,
            "{name}: every CREATE TABLE needs IF NOT EXISTS"
        );
    }
}

#[test]
fn no_migration_carries_a_rollback_script() {
    for (name, text) in PG_FILES.into_iter().chain(MYSQL_FILES) {
        let upper = text.to_ascii_uppercase();
        assert!(
            !upper.contains("DOWN MIGRATION") && !upper.contains("ROLLBACK"),
            "{name}: migrations are forward-only"
        );
        assert!(
            !upper.contains("DROP TABLE") && !upper.contains("DROP INDEX"),
            "{name}: no rollback statements may remain"
        );
    }
}

#[test]
fn no_tree_carries_two_indexes_with_the_same_shape() {
    for (dialect, files) in [
        (Dialect::Postgres, PG_FILES.as_slice()),
        (Dialect::MySql, MYSQL_FILES.as_slice()),
    ] {
        let schema = parse_tree(dialect, files);
        let duplicates = duplicate_shapes(&schema);
        assert!(
            duplicates.is_empty(),
            "redundant indexes:\n{}",
            duplicates.join("\n")
        );
    }
}

#[test]
fn comparator_rejects_an_index_that_exists_in_one_tree_only() {
    let postgres = parse_sources(
        Dialect::Postgres,
        &["CREATE TABLE IF NOT EXISTS t (
                 id UUID PRIMARY KEY DEFAULT gen_random_uuid()
             );
             CREATE INDEX IF NOT EXISTS idx_shared ON t (id);
             CREATE INDEX IF NOT EXISTS idx_postgres_only ON t (id);"],
    );
    let mysql = parse_sources(
        Dialect::MySql,
        &["CREATE TABLE IF NOT EXISTS t (
               id BINARY(16) NOT NULL PRIMARY KEY,
               KEY idx_shared (id)
           ) ENGINE=InnoDB;"],
    );
    let problems = compare(&postgres, &mysql);
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("idx_postgres_only")),
        "an index present in one tree only must fail loudly, got {problems:?}"
    );
}

#[test]
fn comparator_rejects_two_indexes_with_the_same_shape() {
    let schema = parse_sources(
        Dialect::Postgres,
        &["CREATE TABLE IF NOT EXISTS t (
               id UUID PRIMARY KEY,
               CONSTRAINT uq_t_id UNIQUE (id)
           );
           CREATE INDEX IF NOT EXISTS idx_t_id ON t (id);"],
    );
    let duplicates = duplicate_shapes(&schema);
    assert_eq!(
        duplicates.len(),
        1,
        "a unique constraint duplicated by a plain index must be flagged: {duplicates:?}"
    );
}

fn column_type(schema: &Schema, table: &str, column: &str) -> String {
    schema
        .tables
        .get(table)
        .unwrap_or_else(|| panic!("table `{table}` is missing"))
        .columns
        .iter()
        .find(|candidate| candidate.name == column)
        .unwrap_or_else(|| panic!("column `{table}.{column}` is missing"))
        .ty
        .clone()
}
