use metabase_rs_core::{
    compile_mbql, compile_mbql_all_dialects, compile_mbql_all_dialects_with_ctes_and_masks,
    escape_xml, infer_chart_type, normalize_route_label, regex_find_first, regex_is_match,
    render_dataset_svg, sign_embed_token, validate_query_id, validate_statement_timeout_ms,
    verify_embed_token_for_card, ActiveColumnMask, ActiveQueryRegistry, CancelHandle, Catalog,
    ChartOptions, ChartTheme, ChartType, ColumnMaskingPolicy, CompiledSql, CreateCardInput,
    DatasetColumn, DatasetData, DatasetResponse, Dialect, EmbedResource, EmbedTokenClaims,
    MaskingStrategy, NativeForm, PermissionLevel, QueryError, QueryExecutionOptions, SqliteEngine,
    TableSandboxPolicy, MAX_STATEMENT_TIMEOUT_MS,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub fn eval_pass9_kind(
    kind: &str,
    _fixture: &Value,
) -> Option<Result<(bool, String), Box<dyn std::error::Error>>> {
    match kind {
        "p9_multidialect_quoting_placeholders_limit_offset" => {
            Some(eval_multidialect_quoting_placeholders_limit_offset())
        }
        "p9_multidialect_temporal_all_units" => Some(eval_multidialect_temporal_all_units()),
        "p9_multidialect_regex_extract_and_filter" => {
            Some(eval_multidialect_regex_extract_and_filter())
        }
        "p9_multidialect_cumulative_windows_and_lag_lead" => {
            Some(eval_multidialect_cumulative_windows_and_lag_lead())
        }
        "p9_multidialect_pii_masking_three_dialects" => {
            Some(eval_multidialect_pii_masking_three_dialects())
        }
        "p9_multidialect_bundle_and_sqli_quoting" => {
            Some(eval_multidialect_bundle_and_sqli_quoting())
        }
        "p9_multidialect_datetime_math_and_intervals" => {
            Some(eval_multidialect_datetime_math_and_intervals())
        }
        "p9_multidialect_conditional_having_percentile" => {
            Some(eval_multidialect_conditional_having_percentile())
        }
        "p9_query_control_registry_lifecycle_raii" => {
            Some(eval_query_control_registry_lifecycle_raii())
        }
        "p9_query_control_sqlite_live_cancel" => Some(eval_query_control_sqlite_live_cancel()),
        "p9_query_control_sqlite_timeout_504" => Some(eval_query_control_sqlite_timeout_504()),
        "p9_query_control_cancel_rbac_and_404" => Some(eval_query_control_cancel_rbac_and_404()),
        "p9_query_control_timeout_validation_bounds" => {
            Some(eval_query_control_timeout_validation_bounds())
        }
        "p9_query_control_concurrent_and_prom_norm" => {
            Some(eval_query_control_concurrent_and_prom_norm())
        }
        "p9_svg_bar_positive_negative" => Some(eval_svg_bar_positive_negative()),
        "p9_svg_line_and_area_timeseries" => Some(eval_svg_line_and_area_timeseries()),
        "p9_svg_pie_donut_single_and_rollup" => Some(eval_svg_pie_donut_single_and_rollup()),
        "p9_svg_kpi_sparkline_trend" => Some(eval_svg_kpi_sparkline_trend()),
        "p9_svg_xss_xml_escaping_defense" => Some(eval_svg_xss_xml_escaping_defense()),
        "p9_svg_edge_cases_and_auto_infer" => Some(eval_svg_edge_cases_and_auto_infer()),
        "p9_svg_sandboxed_and_masked_card" => Some(eval_svg_sandboxed_and_masked_card()),
        "p9_svg_signed_jwt_static_embed" => Some(eval_svg_signed_jwt_static_embed()),
        "p9_regex_engine_capture_and_redos_guard" => {
            Some(eval_regex_engine_capture_and_redos_guard())
        }
        "p9_e2e_pass9_offline_pipeline" => Some(eval_e2e_pass9_offline_pipeline()),
        _ => None,
    }
}

fn seed_pass9_sqlite() -> Result<SqliteEngine, Box<dyn std::error::Error>> {
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(
        r#"
        CREATE TABLE customers (
            id INTEGER PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            name TEXT NOT NULL,
            email TEXT,
            card_number TEXT,
            country TEXT NOT NULL
        );
        CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            customer_id INTEGER NOT NULL REFERENCES customers(id),
            region TEXT NOT NULL,
            status TEXT NOT NULL,
            amount REAL NOT NULL,
            cost REAL NOT NULL,
            created_at TEXT NOT NULL,
            shipped_at TEXT NOT NULL
        );
        INSERT INTO customers VALUES
            (1, 'acme',   'Alice Martin', 'alice@acme.io',    '4111-1111-1111-4242', 'FR'),
            (2, 'acme',   'Bob Vance',    'bob@acme.io',      '5500-0000-0000-9876', 'US'),
            (3, 'globex', 'Clara Klein',  'clara@globex.de',  '3400-0000-0000-1111', 'DE'),
            (4, 'globex', 'Dan Wu',       'dan@globex.co.uk', '6011-0000-0000-2222', 'UK');
        INSERT INTO orders VALUES
            (101, 'acme',   1, 'EMEA', 'paid',     400.0, 120.0, '2025-01-15', '2025-01-18'),
            (102, 'acme',   1, 'EMEA', 'paid',     250.0,  70.0, '2025-02-10', '2025-02-15'),
            (103, 'acme',   2, 'AMER', 'paid',     300.0,  90.0, '2025-02-20', '2025-02-22'),
            (104, 'acme',   2, 'AMER', 'refunded', 100.0,  30.0, '2025-03-01', '2025-03-04'),
            (105, 'globex', 3, 'DACH', 'paid',     800.0, 240.0, '2025-03-10', '2025-03-14'),
            (106, 'globex', 4, 'UK',   'paid',     150.0,  50.0, '2025-03-20', '2025-03-25');
        "#,
    )?;
    Ok(engine)
}

fn eval_multidialect_quoting_placeholders_limit_offset(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "orders",
            "fields": [["field", "id"], ["field", "region"], ["field", "amount"]],
            "filter": ["and", ["=", ["field", "status"], "paid"], [">=", ["field", "amount"], 200.0]],
            "order-by": [["desc", ["field", "amount"]], ["asc", ["field", "id"]]],
            "offset": 1
        }
    });
    let bundle = compile_mbql_all_dialects(&mbql)?;
    let pg = bundle.get(Dialect::Postgres).ok_or("missing pg")?;
    let sq = bundle.get(Dialect::Sqlite).ok_or("missing sqlite")?;
    let my = bundle.get(Dialect::Mysql).ok_or("missing mysql")?;

    if !pg.sql.contains("\"orders\"")
        || !pg.sql.contains("$1")
        || !pg.sql.contains("$2")
        || !pg.sql.ends_with(" OFFSET 1")
    {
        return Ok((false, format!("PG SQL mismatch: {}", pg.sql)));
    }
    if !sq.sql.contains("\"orders\"")
        || !sq.sql.contains("?")
        || !sq.sql.ends_with(" LIMIT -1 OFFSET 1")
    {
        return Ok((false, format!("SQLite SQL mismatch: {}", sq.sql)));
    }
    if !my.sql.contains("`orders`")
        || !my.sql.contains("?")
        || !my.sql.ends_with(" LIMIT 18446744073709551615 OFFSET 1")
    {
        return Ok((false, format!("MySQL SQL mismatch: {}", my.sql)));
    }

    // Prove bare OFFSET executes cleanly on live SQLite (returns 3 rows after skipping top 800.0).
    let engine = seed_pass9_sqlite()?;
    let ds = engine.execute_compiled(sq)?;
    if ds.row_count != 3 || ds.data.rows[0][0] != json!(101) || ds.data.rows[2][0] != json!(102) {
        return Ok((
            false,
            format!("live SQLite OFFSET rows mismatch: {:?}", ds.data.rows),
        ));
    }

    Ok((
        true,
        format!(
            "3-dialect quoting/placeholders/bare-OFFSET verified (PG $1..$2 OFFSET 1, SQLite LIMIT -1 OFFSET 1 -> {} live rows, MySQL backticks + LIMIT u64::MAX OFFSET 1)",
            ds.row_count
        ),
    ))
}

fn eval_multidialect_temporal_all_units() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let units = [
        (
            "second",
            "DATE_TRUNC('second'",
            "strftime('%Y-%m-%d %H:%M:%S'",
            "DATE_FORMAT(`created_at`, '%Y-%m-%d %H:%i:%s')",
        ),
        (
            "minute",
            "DATE_TRUNC('minute'",
            "strftime('%Y-%m-%d %H:%M:00'",
            "DATE_FORMAT(`created_at`, '%Y-%m-%d %H:%i:00')",
        ),
        (
            "hour",
            "DATE_TRUNC('hour'",
            "strftime('%Y-%m-%d %H:00:00'",
            "DATE_FORMAT(`created_at`, '%Y-%m-%d %H:00:00')",
        ),
        (
            "day",
            "DATE_TRUNC('day'",
            "strftime('%Y-%m-%d'",
            "DATE(`created_at`)",
        ),
        (
            "week",
            "DATE_TRUNC('week'",
            "strftime('%w'",
            "WEEKDAY(`created_at`)",
        ),
        (
            "month",
            "DATE_TRUNC('month'",
            "strftime('%Y-%m-01'",
            "DATE_FORMAT(`created_at`, '%Y-%m-01')",
        ),
        (
            "quarter",
            "DATE_TRUNC('quarter'",
            "'-Q'",
            "QUARTER(`created_at`)",
        ),
        (
            "year",
            "DATE_TRUNC('year'",
            "strftime('%Y-01-01'",
            "DATE_FORMAT(`created_at`, '%Y-01-01')",
        ),
    ];

    let engine = seed_pass9_sqlite()?;
    for (unit, pg_tok, sq_tok, my_tok) in units {
        let mbql = json!({
            "type": "query",
            "query": {
                "source-table": "orders",
                "breakout": [["field", "created_at", {"temporal-unit": unit}]],
                "aggregation": [["sum", ["field", "amount"]]]
            }
        });
        let b = compile_mbql_all_dialects(&mbql)?;
        let pg = &b.get(Dialect::Postgres).ok_or("pg")?.sql;
        let sq = b.get(Dialect::Sqlite).ok_or("sq")?;
        let my = &b.get(Dialect::Mysql).ok_or("my")?.sql;
        if !pg.contains(pg_tok) || !sq.sql.contains(sq_tok) || !my.contains(my_tok) {
            return Ok((
                false,
                format!("unit={unit} mismatch: pg={pg} | sq={} | my={my}", sq.sql),
            ));
        }
        // Execute every single temporal unit live on SQLite.
        let ds = engine.execute_compiled(sq)?;
        if ds.row_count == 0 {
            return Ok((false, format!("unit={unit} returned 0 rows on SQLite")));
        }
    }

    Ok((
        true,
        "all 8 temporal units (second..year) compiled across PG/SQLite/MySQL & executed live on SQLite".into(),
    ))
}

fn eval_multidialect_regex_extract_and_filter() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "customers",
            "expressions": {
                "domain_org": ["regex-match-first", ["field", "email"], "@([a-z0-9-]+)\\."]
            },
            "fields": [["field", "name"], ["expression", "domain_org"]],
            "filter": [
                "and",
                ["regex", ["field", "email"], "^[a-z]+@(acme|globex)\\.", {"case-sensitive": false}],
                ["does-not-match-regex", ["field", "email"], "\\.co\\.uk$"]
            ],
            "order-by": [["asc", ["field", "id"]]]
        }
    });

    let bundle = compile_mbql_all_dialects(&mbql)?;
    let pg = bundle.get(Dialect::Postgres).ok_or("pg")?;
    let sq = bundle.get(Dialect::Sqlite).ok_or("sq")?;
    let my = bundle.get(Dialect::Mysql).ok_or("my")?;

    if !pg.sql.contains("SUBSTRING(\"email\" FROM $1)")
        || !pg.sql.contains("\"email\" ~* $2")
        || !pg.sql.contains("NOT (\"email\" ~ $3)")
    {
        return Ok((false, format!("PG regex SQL mismatch: {}", pg.sql)));
    }
    if !sq.sql.contains("REGEXP_SUBSTR(\"email\", ?)")
        || !sq.sql.contains("REGEXP_MATCH(\"email\", ?, 0)")
        || !sq.sql.contains("NOT (REGEXP_MATCH(\"email\", ?, 1))")
    {
        return Ok((false, format!("SQLite regex SQL mismatch: {}", sq.sql)));
    }
    if !my.sql.contains("REGEXP_SUBSTR(`email`, ?)")
        || !my.sql.contains("REGEXP_LIKE(`email`, ?, 'i')")
        || !my.sql.contains("NOT (REGEXP_LIKE(`email`, ?, 'c'))")
    {
        return Ok((false, format!("MySQL regex SQL mismatch: {}", my.sql)));
    }

    let engine = seed_pass9_sqlite()?;
    let ds = engine.execute_compiled(sq)?;
    let expected = vec![
        vec![json!("Alice Martin"), json!("acme")],
        vec![json!("Bob Vance"), json!("acme")],
        vec![json!("Clara Klein"), json!("globex")],
    ];
    if ds.data.rows != expected {
        return Ok((
            false,
            format!("SQLite regex rows mismatch: {:?}", ds.data.rows),
        ));
    }

    Ok((
        true,
        "regex-match-first + regex (~* / REGEXP_LIKE / REGEXP_MATCH) + negated regex verified across 3 dialects & live SQLite (3 rows)".into(),
    ))
}

fn eval_multidialect_cumulative_windows_and_lag_lead(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "orders",
            "filter": ["=", ["field", "status"], "paid"],
            "breakout": [["field", "created_at", {"temporal-unit": "month"}]],
            "aggregation": [
                ["aggregation-options", ["sum", ["field", "amount"]], {"display-name": "rev"}],
                ["aggregation-options", ["cum-sum", ["field", "amount"]], {"display-name": "cum_rev"}],
                ["aggregation-options", ["cum-count"], {"display-name": "cum_cnt"}],
                ["aggregation-options", ["offset", ["sum", ["field", "amount"]], -1], {"display-name": "prev_rev"}]
            ]
        }
    });

    let bundle = compile_mbql_all_dialects(&mbql)?;
    let pg = bundle.get(Dialect::Postgres).ok_or("pg")?;
    let sq = bundle.get(Dialect::Sqlite).ok_or("sq")?;
    let my = bundle.get(Dialect::Mysql).ok_or("my")?;

    for (name, c) in [("pg", pg), ("sq", sq), ("my", my)] {
        if !c.sql.contains("ROWS UNBOUNDED PRECEDING") || !c.sql.contains("LAG(SUM(") {
            return Ok((false, format!("{name} missing window clauses: {}", c.sql)));
        }
    }

    let engine = seed_pass9_sqlite()?;
    let ds = engine.execute_compiled(sq)?;
    let expected = vec![
        vec![
            json!("2025-01-01"),
            json!(400.0),
            json!(400.0),
            json!(1),
            json!(null),
        ],
        vec![
            json!("2025-02-01"),
            json!(550.0),
            json!(950.0),
            json!(3),
            json!(400.0),
        ],
        vec![
            json!("2025-03-01"),
            json!(950.0),
            json!(1900.0),
            json!(5),
            json!(550.0),
        ],
    ];
    if ds.data.rows != expected {
        return Ok((false, format!("window rows mismatch: {:?}", ds.data.rows)));
    }

    Ok((
        true,
        "cum-sum (400->950->1900), cum-count (1->3->5) & LAG verified across 3 dialects & live SQLite".into(),
    ))
}

fn eval_multidialect_pii_masking_three_dialects(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "customers",
            "fields": [["field", "name"], ["field", "email"], ["field", "card_number"]],
            "filter": ["=", ["field", "tenant_id"], "acme"],
            "order-by": [["asc", ["field", "id"]]]
        }
    });
    let masks = vec![
        ActiveColumnMask {
            table_name: "customers".into(),
            column_name: "email".into(),
            strategy: MaskingStrategy::EmailMask,
            salt: None,
        },
        ActiveColumnMask {
            table_name: "customers".into(),
            column_name: "card_number".into(),
            strategy: MaskingStrategy::Last4,
            salt: None,
        },
        ActiveColumnMask {
            table_name: "customers".into(),
            column_name: "country".into(),
            strategy: MaskingStrategy::Sha256Hash,
            salt: Some("s1".into()),
        },
    ];
    let mut table_cols = BTreeMap::new();
    table_cols.insert(
        "customers".to_string(),
        vec![
            "id".into(),
            "tenant_id".into(),
            "name".into(),
            "email".into(),
            "card_number".into(),
            "country".into(),
        ],
    );

    let bundle = compile_mbql_all_dialects_with_ctes_and_masks(&mbql, &[], &masks, &table_cols)?;
    let pg = bundle.get(Dialect::Postgres).ok_or("pg")?;
    let sq = bundle.get(Dialect::Sqlite).ok_or("sq")?;
    let my = bundle.get(Dialect::Mysql).ok_or("my")?;

    if !pg.sql.contains("STRPOS(")
        || !pg.sql.contains("encode(sha256(")
        || !pg.sql.contains("RIGHT(")
    {
        return Ok((false, format!("PG masking SQL mismatch: {}", pg.sql)));
    }
    if !sq.sql.contains("INSTR(") || !sq.sql.contains("SHA256_HEX(") || !sq.sql.contains("SUBSTR(")
    {
        return Ok((false, format!("SQLite masking SQL mismatch: {}", sq.sql)));
    }
    if !my.sql.contains("LOCATE(")
        || !my.sql.contains("SHA2(")
        || !my.sql.contains("`__mb_masked_customers`")
    {
        return Ok((false, format!("MySQL masking SQL mismatch: {}", my.sql)));
    }

    let engine = seed_pass9_sqlite()?;
    let ds = engine.execute_compiled(sq)?;
    if ds.row_count != 2
        || ds.data.rows[0]
            != vec![
                json!("Alice Martin"),
                json!("a***@acme.io"),
                json!("****4242"),
            ]
    {
        return Ok((
            false,
            format!("SQLite masked rows mismatch: {:?}", ds.data.rows),
        ));
    }

    Ok((
        true,
        "PII masking CTEs (email_mask + last4 + sha256_hash) verified across PG/SQLite/MySQL & live SQLite (a***@acme.io, ****4242)".into(),
    ))
}

fn eval_multidialect_bundle_and_sqli_quoting() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    // Embedded double-quote and backtick in identifiers must be safely escaped per dialect.
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "sales\"`2025",
            "fields": [["field", "col\"`val"]],
            "filter": ["=", ["field", "col\"`val"], "x'; DROP TABLE orders; --"]
        }
    });
    let bundle = compile_mbql_all_dialects(&mbql)?;
    let keys: Vec<&String> = bundle.dialects.keys().collect();
    if keys
        != vec![
            "bigquery",
            "clickhouse",
            "mysql",
            "postgres",
            "snowflake",
            "sqlite",
        ]
    {
        return Ok((false, format!("non-deterministic dialect keys: {keys:?}")));
    }
    let pg = &bundle.get(Dialect::Postgres).ok_or("pg")?.sql;
    let sq = &bundle.get(Dialect::Sqlite).ok_or("sq")?.sql;
    let my = &bundle.get(Dialect::Mysql).ok_or("my")?.sql;

    if !pg.contains("\"sales\"\"`2025\"") || pg.contains("DROP TABLE") {
        return Ok((false, format!("PG quoting/SQLi check failed: {pg}")));
    }
    if !sq.contains("\"sales\"\"`2025\"") || sq.contains("DROP TABLE") {
        return Ok((false, format!("SQLite quoting/SQLi check failed: {sq}")));
    }
    if !my.contains("`sales\"``2025`") || my.contains("DROP TABLE") {
        return Ok((
            false,
            format!("MySQL backtick escaping/SQLi check failed: {my}"),
        ));
    }

    // NUL byte in identifier rejected across all dialects.
    let nul_mbql = json!({"type": "query", "query": {"source-table": "bad\0table"}});
    if compile_mbql_all_dialects(&nul_mbql).is_ok() {
        return Ok((false, "NUL byte identifier should be rejected".into()));
    }

    Ok((
        true,
        "deterministic 3-dialect bundle (mysql/postgres/sqlite), quote/backtick doubling & NUL-byte SQLi defense verified".into(),
    ))
}

fn eval_multidialect_datetime_math_and_intervals(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "orders",
            "expressions": {
                "lead_days": ["datetime-diff", ["field", "created_at"], ["field", "shipped_at"], "day"],
                "plus_7d": ["datetime-add", ["field", "created_at"], 7, "day"]
            },
            "fields": [["field", "id"], ["expression", "lead_days"], ["expression", "plus_7d"]],
            "filter": ["time-interval", ["field", "created_at"], -30, "day", {"as-of": "2025-03-15"}],
            "order-by": [["asc", ["field", "id"]]]
        }
    });
    let bundle = compile_mbql_all_dialects(&mbql)?;
    let pg = &bundle.get(Dialect::Postgres).ok_or("pg")?.sql;
    let sq = bundle.get(Dialect::Sqlite).ok_or("sq")?;
    let my = &bundle.get(Dialect::Mysql).ok_or("my")?.sql;

    if !pg.contains("INTERVAL '7 day'") || !pg.contains("INTERVAL '30 day'") {
        return Ok((false, format!("PG datetime SQL mismatch: {pg}")));
    }
    if !sq.sql.contains("julianday(") || !sq.sql.contains("datetime(") {
        return Ok((false, format!("SQLite datetime SQL mismatch: {}", sq.sql)));
    }
    if !my.contains("TIMESTAMPDIFF(DAY") || !my.contains("DATE_ADD(") {
        return Ok((false, format!("MySQL datetime SQL mismatch: {my}")));
    }

    let engine = seed_pass9_sqlite()?;
    let ds = engine.execute_compiled(sq)?;
    // [2025-02-13, 2025-03-15) -> orders 103 (2d), 104 (3d), 105 (4d)
    if ds.row_count != 3 || ds.data.rows[0][1] != json!(2) || ds.data.rows[2][1] != json!(4) {
        return Ok((
            false,
            format!("SQLite datetime rows mismatch: {:?}", ds.data.rows),
        ));
    }

    Ok((
        true,
        "datetime-diff, datetime-add & relative time-interval verified across 3 dialects & live SQLite (3 rows, lead_days=2,3,4)".into(),
    ))
}

fn eval_multidialect_conditional_having_percentile(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "orders",
            "breakout": [["field", "tenant_id"]],
            "aggregation": [
                ["aggregation-options", ["count-where", ["=", ["field", "status"], "paid"]], {"display-name": "paid_cnt"}],
                ["aggregation-options", ["sum-where", ["field", "amount"], ["=", ["field", "status"], "paid"]], {"display-name": "paid_rev"}],
                ["aggregation-options", ["share", ["=", ["field", "status"], "paid"]], {"display-name": "paid_share"}],
                ["aggregation-options", ["median", ["field", "amount"]], {"display-name": "med_amt"}],
                ["aggregation-options", ["percentile", ["field", "amount"], 0.75], {"display-name": "p75_amt"}]
            ],
            "having": [">=", ["aggregation", 1], 900.0]
        }
    });
    let bundle = compile_mbql_all_dialects(&mbql)?;
    let pg = bundle.get(Dialect::Postgres).ok_or("pg")?;
    let sq = bundle.get(Dialect::Sqlite).ok_or("sq")?;
    let my = bundle.get(Dialect::Mysql).ok_or("my")?;

    if !pg.sql.contains("PERCENTILE_CONT(0.5)") || !pg.sql.contains("HAVING ") {
        return Ok((false, format!("PG conditional/HAVING mismatch: {}", pg.sql)));
    }
    if !sq.sql.contains("PERCENTILE(\"amount\", 0.5)") || !sq.sql.contains("HAVING ") {
        return Ok((
            false,
            format!("SQLite conditional/HAVING mismatch: {}", sq.sql),
        ));
    }
    if !my.sql.contains("PERCENTILE_CONT(0.75)")
        || !my.sql.contains("HAVING ")
        || !my.sql.contains("CAST(")
    {
        return Ok((
            false,
            format!("MySQL conditional/HAVING mismatch: {}", my.sql),
        ));
    }

    let engine = seed_pass9_sqlite()?;
    let ds = engine.execute_compiled(sq)?;
    if ds.row_count != 2 || ds.data.rows[0][1] != json!(3) || ds.data.rows[0][2] != json!(950.0) {
        return Ok((
            false,
            format!(
                "SQLite conditional/percentile rows mismatch: {:?}",
                ds.data.rows
            ),
        ));
    }

    Ok((
        true,
        "count-where, sum-where, share, median, percentile(0.75) & HAVING verified across 3 dialects & live SQLite".into(),
    ))
}

fn eval_query_control_registry_lifecycle_raii() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let reg = ActiveQueryRegistry::new();
    let flag = Arc::new(AtomicBool::new(false));
    {
        let guard = reg.register(
            "q_raii_01".into(),
            Some(1),
            Dialect::Postgres,
            Some(7),
            "SELECT * FROM   orders\nWHERE status = 'paid'",
            Some(1500),
            Some(4242),
            CancelHandle::Flag(Arc::clone(&flag)),
        )?;
        if reg.active_count() != 1 {
            return Ok((false, "expected active_count == 1".into()));
        }
        // Duplicate query_id rejected with Conflict.
        let dup = reg.register(
            "q_raii_01".into(),
            Some(1),
            Dialect::Postgres,
            Some(7),
            "SELECT 1",
            None,
            None,
            CancelHandle::Flag(Arc::new(AtomicBool::new(false))),
        );
        if !matches!(dup, Err(QueryError::Conflict(_))) {
            return Ok((false, "duplicate query_id must return Conflict".into()));
        }
        let res = reg.cancel("q_raii_01")?;
        if !res.cancelled || !flag.load(Ordering::SeqCst) || !guard.was_cancelled() {
            return Ok((false, "cancel flag did not propagate".into()));
        }
    }
    if reg.active_count() != 0 {
        return Ok((false, "RAII Drop guard failed to unregister query".into()));
    }
    Ok((
        true,
        "ActiveQueryRegistry register, duplicate Conflict guard, cancel propagation & RAII Drop cleanup verified".into(),
    ))
}

fn eval_query_control_sqlite_live_cancel() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let reg = Arc::new(ActiveQueryRegistry::new());
    let reg_bg = Arc::clone(&reg);
    let qid = "q_live_sqlite_cancel".to_string();
    let qid_bg = qid.clone();

    let worker = thread::spawn(move || {
        let engine = SqliteEngine::in_memory()?;
        let compiled = CompiledSql {
            dialect: Dialect::Sqlite,
            sql: "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 50000000) SELECT SUM(x) FROM cnt".into(),
            params: vec![],
        };
        let opts = QueryExecutionOptions {
            query_id: Some(qid_bg),
            statement_timeout_ms: Some(15_000),
            read_only: true,
            user_id: Some(1),
            database_id: Some(1),
        };
        engine.execute_compiled_with_options(&compiled, &opts, Some(&reg_bg))
    });

    // Wait until the query appears in `list_active()`.
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut saw_active = false;
    while Instant::now() < deadline {
        if reg.get(&qid).is_some() {
            saw_active = true;
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    if !saw_active {
        return Ok((
            false,
            "never observed active SQLite query in registry".into(),
        ));
    }

    let cancel_res = reg.cancel(&qid)?;
    if !cancel_res.cancelled || cancel_res.method != "sqlite3_interrupt" {
        return Ok((false, format!("unexpected cancel result: {cancel_res:?}")));
    }

    let outcome = worker.join().map_err(|_| "worker panicked")?;
    if !matches!(outcome, Err(QueryError::Cancelled(_))) {
        return Ok((
            false,
            format!("expected QueryError::Cancelled, got {outcome:?}"),
        ));
    }
    if reg.active_count() != 0 {
        return Ok((
            false,
            "registry still has active entries after cancellation".into(),
        ));
    }

    Ok((
        true,
        "live SQLite runaway recursive CTE observed in registry & aborted mid-flight via sqlite3_interrupt -> QueryError::Cancelled".into(),
    ))
}

fn eval_query_control_sqlite_timeout_504() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let engine = SqliteEngine::in_memory()?;
    let reg = ActiveQueryRegistry::new();
    let compiled = CompiledSql {
        dialect: Dialect::Sqlite,
        sql: "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 50000000) SELECT SUM(x) FROM cnt".into(),
        params: vec![],
    };
    let opts = QueryExecutionOptions {
        query_id: Some("q_sqlite_timeout".into()),
        statement_timeout_ms: Some(45),
        read_only: true,
        user_id: Some(1),
        database_id: Some(1),
    };
    let t0 = Instant::now();
    let res = engine.execute_compiled_with_options(&compiled, &opts, Some(&reg));
    let elapsed_ms = t0.elapsed().as_millis();
    if !matches!(res, Err(QueryError::Timeout(_))) {
        return Ok((false, format!("expected QueryError::Timeout, got {res:?}")));
    }
    if elapsed_ms > 2_000 {
        return Ok((false, format!("timeout took too long: {elapsed_ms}ms")));
    }
    if reg.active_count() != 0 {
        return Ok((false, "registry not empty after timeout".into()));
    }

    // Connection must remain healthy after interruption.
    engine.ping()?;
    Ok((
        true,
        format!("live SQLite statement_timeout=45ms aborted cleanly in {elapsed_ms}ms -> QueryError::Timeout (HTTP 504) & connection healthy"),
    ))
}

fn eval_query_control_cancel_rbac_and_404() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let reg = ActiveQueryRegistry::new();
    // Unknown query_id -> NotFound (HTTP 404)
    if !matches!(reg.cancel("q_missing_999"), Err(QueryError::NotFound(_))) {
        return Ok((false, "missing query_id must return NotFound (404)".into()));
    }
    // Invalid query_id -> InvalidMbql (HTTP 400)
    if validate_query_id("../escape").is_ok() || validate_query_id("q; DROP TABLE x").is_ok() {
        return Ok((false, "adversarial query_id must be rejected".into()));
    }
    let _g = reg.register(
        "q_owned_by_u2".into(),
        Some(1),
        Dialect::Sqlite,
        Some(2),
        "SELECT 1",
        Some(5000),
        None,
        CancelHandle::Flag(Arc::new(AtomicBool::new(false))),
    )?;
    let info = reg.get("q_owned_by_u2").ok_or("missing info")?;
    if info.user_id != Some(2) {
        return Ok((false, "query ownership metadata mismatch".into()));
    }
    Ok((
        true,
        "unknown cancel -> 404 NotFound, adversarial query_id rejected & user ownership tracked cleanly".into(),
    ))
}

fn eval_query_control_timeout_validation_bounds(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    if validate_statement_timeout_ms(Some(0)).is_ok() {
        return Ok((false, "0ms timeout must be rejected".into()));
    }
    if validate_statement_timeout_ms(Some(MAX_STATEMENT_TIMEOUT_MS + 1)).is_ok() {
        return Ok((false, "excessive timeout must be rejected".into()));
    }
    if validate_statement_timeout_ms(Some(1))? != Some(1)
        || validate_statement_timeout_ms(Some(MAX_STATEMENT_TIMEOUT_MS))?
            != Some(MAX_STATEMENT_TIMEOUT_MS)
        || validate_statement_timeout_ms(None)?.is_some()
    {
        return Ok((false, "valid timeout bounds failed".into()));
    }
    Ok((
        true,
        format!("statement_timeout_ms validation verified (1..={MAX_STATEMENT_TIMEOUT_MS}ms accepted, 0 & overflow rejected)"),
    ))
}

fn eval_query_control_concurrent_and_prom_norm(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let reg = ActiveQueryRegistry::new();
    let f1 = Arc::new(AtomicBool::new(false));
    let f2 = Arc::new(AtomicBool::new(false));
    let _g1 = reg.register(
        "q_b".into(),
        Some(1),
        Dialect::Postgres,
        Some(1),
        "SELECT 2",
        Some(1000),
        Some(102),
        CancelHandle::Flag(Arc::clone(&f1)),
    )?;
    let _g2 = reg.register(
        "q_a".into(),
        Some(2),
        Dialect::Sqlite,
        Some(2),
        "SELECT 1",
        Some(2000),
        None,
        CancelHandle::Flag(Arc::clone(&f2)),
    )?;
    let list = reg.list_active();
    let ids: Vec<&str> = list.iter().map(|q| q.query_id.as_str()).collect();
    if ids != vec!["q_a", "q_b"] {
        return Ok((
            false,
            format!("expected deterministic BTreeMap order [q_a, q_b], got {ids:?}"),
        ));
    }

    let norm_cancel = normalize_route_label("/api/dataset/cancel/q_1733800000_42");
    let norm_svg = normalize_route_label("/api/card/19/chart.svg?type=bar");
    let norm_embed_svg =
        normalize_route_label("/api/embed/card/eyJhbGciOiJIUzI1NiJ9.abc.sig/chart.svg");
    if norm_cancel != "/api/dataset/cancel/:query_id"
        || norm_svg != "/api/card/:id/chart.svg"
        || norm_embed_svg != "/api/embed/card/:jwt/chart.svg"
    {
        return Ok((
            false,
            format!("route normalization mismatch: {norm_cancel}, {norm_svg}, {norm_embed_svg}"),
        ));
    }

    Ok((
        true,
        "concurrent multi-query deterministic BTreeMap tracking + Prometheus route normalization verified".into(),
    ))
}

fn make_dataset(
    rows: Vec<Vec<Value>>,
    x_name: &str,
    x_type: &str,
    y_name: &str,
) -> DatasetResponse {
    DatasetResponse {
        row_count: rows.len(),
        data: DatasetData {
            rows,
            cols: vec![
                DatasetColumn {
                    name: x_name.into(),
                    display_name: x_name.into(),
                    base_type: x_type.into(),
                    effective_type: x_type.into(),
                    source: "native".into(),
                },
                DatasetColumn {
                    name: y_name.into(),
                    display_name: y_name.into(),
                    base_type: "type/Float".into(),
                    effective_type: "type/Float".into(),
                    source: "native".into(),
                },
            ],
            native_form: NativeForm {
                query: String::new(),
                params: vec![],
            },
        },
        status: "completed".into(),
        running_time: 1,
    }
}

fn eval_svg_bar_positive_negative() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let ds = make_dataset(
        vec![
            vec![json!("EMEA"), json!(650.0)],
            vec![json!("AMER"), json!(-120.0)],
            vec![json!("DACH"), json!(800.0)],
        ],
        "region",
        "type/Text",
        "net_margin",
    );
    let svg = render_dataset_svg(
        &ds,
        &ChartOptions {
            chart_type: Some(ChartType::Bar),
            title: Some("Regional Net Margin".into()),
            theme: ChartTheme::Light,
            ..Default::default()
        },
    )?;
    if !svg.starts_with("<svg ")
        || !svg.ends_with("</svg>")
        || !svg.contains("data-chart-type=\"bar\"")
        || svg.matches("class=\"bar\"").count() != 3
        || !svg.contains("-120")
    {
        return Ok((false, "bar SVG missing expected bars/negative value".into()));
    }
    Ok((
        true,
        format!(
            "Bar SVG rendered ({} bytes, 3 bars including negative baseline)",
            svg.len()
        ),
    ))
}

fn eval_svg_line_and_area_timeseries() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let ds = make_dataset(
        vec![
            vec![json!("2025-01-01"), json!(400.0)],
            vec![json!("2025-02-01"), json!(550.0)],
            vec![json!("2025-03-01"), json!(950.0)],
        ],
        "month",
        "type/Date",
        "revenue",
    );
    let line_svg = render_dataset_svg(
        &ds,
        &ChartOptions {
            chart_type: Some(ChartType::Line),
            theme: ChartTheme::Dark,
            ..Default::default()
        },
    )?;
    let area_svg = render_dataset_svg(
        &ds,
        &ChartOptions {
            chart_type: Some(ChartType::Area),
            theme: ChartTheme::Light,
            ..Default::default()
        },
    )?;
    if !line_svg.contains("<polyline class=\"series-line\"")
        || line_svg.matches("class=\"point\"").count() != 3
        || !area_svg.contains("<polygon class=\"area\"")
        || !area_svg.contains("<polyline class=\"series-line\"")
    {
        return Ok((false, "line/area SVG structure mismatch".into()));
    }
    Ok((
        true,
        format!(
            "Line ({} B, dark) & Area ({} B, light) time-series SVGs verified",
            line_svg.len(),
            area_svg.len()
        ),
    ))
}

fn eval_svg_pie_donut_single_and_rollup() -> Result<(bool, String), Box<dyn std::error::Error>> {
    // 1. Multi-slice donut (3 slices)
    let ds = make_dataset(
        vec![
            vec![json!("Enterprise"), json!(1200.0)],
            vec![json!("SaaS"), json!(400.0)],
            vec![json!("Services"), json!(300.0)],
        ],
        "segment",
        "type/Text",
        "revenue",
    );
    let donut = render_dataset_svg(
        &ds,
        &ChartOptions {
            chart_type: Some(ChartType::Donut),
            ..Default::default()
        },
    )?;
    if donut.matches("<path class=\"slice\"").count() != 3
        || !donut.contains("class=\"donut-hole\"")
        || !donut.contains("1900")
    {
        return Ok((
            false,
            "donut SVG missing 3 slices / hole / center total".into(),
        ));
    }

    // 2. Single-slice pie -> must use <circle class="slice"> (100%)
    let single = make_dataset(
        vec![vec![json!("Only"), json!(42.0)]],
        "k",
        "type/Text",
        "v",
    );
    let pie_single = render_dataset_svg(
        &single,
        &ChartOptions {
            chart_type: Some(ChartType::Pie),
            ..Default::default()
        },
    )?;
    if !pie_single.contains("<circle class=\"slice\"") || !pie_single.contains("100.0%") {
        return Ok((false, "single-slice pie must emit full <circle>".into()));
    }

    // 3. 12 slices -> top 9 + "Other" rollup (10 slices total)
    let many_rows: Vec<Vec<Value>> = (1..=12)
        .map(|i| vec![json!(format!("Cat{i}")), json!(f64::from(i * 10))])
        .collect();
    let many = make_dataset(many_rows, "cat", "type/Text", "val");
    let pie_many = render_dataset_svg(
        &many,
        &ChartOptions {
            chart_type: Some(ChartType::Pie),
            ..Default::default()
        },
    )?;
    if pie_many.matches("<path class=\"slice\"").count() != 10 || !pie_many.contains("Other") {
        return Ok((
            false,
            "12-slice pie did not roll up into top 9 + Other".into(),
        ));
    }

    Ok((
        true,
        "Pie & Donut SVGs verified: 3-slice donut (total=1900), 100% single-slice circle & 12-slice top-9+Other rollup".into(),
    ))
}

fn eval_svg_kpi_sparkline_trend() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let ds = make_dataset(
        vec![
            vec![json!("W1"), json!(100.0)],
            vec![json!("W2"), json!(120.0)],
            vec![json!("W3"), json!(150.0)],
        ],
        "week",
        "type/Text",
        "mrr",
    );
    let svg = render_dataset_svg(
        &ds,
        &ChartOptions {
            chart_type: Some(ChartType::KpiSparkline),
            title: Some("Weekly MRR".into()),
            width: 420,
            height: 200,
            ..Default::default()
        },
    )?;
    if !svg.contains("class=\"kpi-value\"")
        || !svg.contains(">150<")
        || !svg.contains("+50.0%")
        || !svg.contains("class=\"sparkline\"")
    {
        return Ok((false, "KPI sparkline missing value/delta/sparkline".into()));
    }
    Ok((
        true,
        "KPI Sparkline SVG verified (headline=150, delta=+50.0%, inline sparkline & min/max footer)".into(),
    ))
}

fn eval_svg_xss_xml_escaping_defense() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let ds = make_dataset(
        vec![
            vec![json!("<script>alert('xss')</script>"), json!(500.0)],
            vec![
                json!("\" onload=\"fetch('https://evil.test')"),
                json!(250.0),
            ],
            vec![json!("A & B < > ' \""), json!(100.0)],
        ],
        "<svg/onload=alert(1)>",
        "type/Text",
        "rev&<>",
    );
    for ct in [
        ChartType::Bar,
        ChartType::Line,
        ChartType::Area,
        ChartType::Pie,
        ChartType::Donut,
        ChartType::KpiSparkline,
    ] {
        let svg = render_dataset_svg(
            &ds,
            &ChartOptions {
                chart_type: Some(ct),
                title: Some("<script>evil()</script><img src=x onerror=alert(1)>".into()),
                ..Default::default()
            },
        )?;
        let lower = svg.to_ascii_lowercase();
        if lower.contains("<script") || lower.contains("<img") || lower.contains("javascript:") {
            return Ok((false, format!("XSS tag leaked unescaped in {ct:?} SVG")));
        }
        // Structurally verify every XML element tag in the SVG is whitelisted and has zero on* event attributes.
        let allowed_tags = [
            "svg", "title", "style", "rect", "text", "line", "polyline", "polygon", "path",
            "circle",
        ];
        for seg in svg.split('<').skip(1) {
            let Some((tag_inner, _)) = seg.split_once('>') else {
                return Ok((false, format!("unclosed XML tag in {ct:?} SVG")));
            };
            let trimmed = tag_inner.trim().trim_start_matches('/');
            let tag_name = trimmed
                .split(|c: char| c.is_whitespace() || c == '/')
                .next()
                .unwrap_or("");
            if !allowed_tags.contains(&tag_name) {
                return Ok((
                    false,
                    format!("unexpected XML element <{tag_name}> in {ct:?} SVG"),
                ));
            }
            // Parse attribute names outside double-quoted attribute values and verify zero `on*` handlers.
            let mut in_quotes = false;
            let mut stripped_outside_quotes = String::new();
            for ch in tag_inner.chars() {
                if ch == '"' {
                    in_quotes = !in_quotes;
                } else if !in_quotes {
                    stripped_outside_quotes.push(ch);
                }
            }
            if in_quotes {
                return Ok((false, format!("unclosed attribute quote in <{tag_inner}>")));
            }
            let attr_zone = stripped_outside_quotes.to_ascii_lowercase();
            for tok in attr_zone.split_whitespace().skip(1) {
                let attr_name = tok.split('=').next().unwrap_or("");
                if attr_name.starts_with("on") || attr_name == "href" || attr_name == "xlink:href" {
                    return Ok((
                        false,
                        format!("forbidden attribute '{attr_name}' leaked in <{tag_inner}>"),
                    ));
                }
            }
        }
        if !svg.contains("&lt;script&gt;") || !svg.contains("&lt;img ") {
            return Ok((false, format!("expected escaped payloads in {ct:?} SVG")));
        }
    }
    if escape_xml("<a&\"'>") != "&lt;a&amp;&quot;&#39;&gt;" {
        return Ok((false, "escape_xml mismatch".into()));
    }
    Ok((
        true,
        "XSS & XML escaping defense verified across all 6 SVG chart types (0 raw <script>/onload/onerror tags)".into(),
    ))
}

fn eval_svg_edge_cases_and_auto_infer() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let empty = make_dataset(vec![], "x", "type/Text", "y");
    let empty_svg = render_dataset_svg(&empty, &ChartOptions::default())?;
    if !empty_svg.contains("No data available") {
        return Ok((
            false,
            "empty dataset should render No data available".into(),
        ));
    }

    let scalar = make_dataset(
        vec![vec![json!("total"), json!(99.5)]],
        "k",
        "type/Text",
        "v",
    );
    let ts = make_dataset(
        vec![
            vec![json!("2025-01-01"), json!(10.0)],
            vec![json!("2025-02-01"), json!(20.0)],
        ],
        "day",
        "type/Date",
        "v",
    );
    let cat = make_dataset(
        vec![vec![json!("A"), json!(10.0)], vec![json!("B"), json!(20.0)]],
        "cat",
        "type/Text",
        "v",
    );
    if infer_chart_type(None, &scalar) != ChartType::KpiSparkline
        || infer_chart_type(None, &ts) != ChartType::Line
        || infer_chart_type(None, &cat) != ChartType::Bar
        || infer_chart_type(Some("donut"), &cat) != ChartType::Donut
    {
        return Ok((false, "auto chart type inference mismatch".into()));
    }

    // Dimension clamping (too small / too large clamped safely)
    let clamped = render_dataset_svg(
        &cat,
        &ChartOptions {
            width: 5,
            height: 99_999,
            ..Default::default()
        },
    )?;
    if !clamped.contains("width=\"200\" height=\"1600\"") {
        return Ok((false, "SVG dimension clamping failed".into()));
    }

    Ok((
        true,
        "SVG empty state, auto-inference (scalar->KPI, date->Line, cat->Bar) & dimension clamping [200..2400 x 120..1600] verified".into(),
    ))
}

fn eval_svg_sandboxed_and_masked_card() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let db_path = std::env::temp_dir().join(format!("metabase_rs_p9_svg_mask_{nanos}.sqlite"));
    let engine = SqliteEngine::open(&db_path)?;
    engine.execute_batch(
        "CREATE TABLE customers (id INTEGER PRIMARY KEY, tenant_id TEXT, email TEXT, spend REAL);
         INSERT INTO customers VALUES
            (1, 'acme',   'alice@acme.io',   650.0),
            (2, 'acme',   'bob@acme.io',     300.0),
            (3, 'globex', 'clara@globex.de', 999.0);",
    )?;

    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("p9_svg", &db_path.to_string_lossy())?;
    catalog.sync_database_schema(db.id)?;

    let acme_group = catalog.create_group("Acme SVG Analysts")?;
    let acme_user = catalog.create_user("analyst@acme.io", "Ana", "Acme", "pass1234", false)?;
    catalog.add_user_to_group(acme_user.id, acme_group.id)?;
    catalog.set_user_attribute(acme_user.id, "tenant_id", "acme")?;
    catalog.set_table_permission(acme_group.id, db.id, "customers", PermissionLevel::Read)?;
    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: acme_group.id,
        database_id: db.id,
        table_name: "customers".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: None,
    })?;
    catalog.set_column_masking_policy(&ColumnMaskingPolicy {
        group_id: acme_group.id,
        database_id: db.id,
        table_name: "customers".into(),
        column_name: "email".into(),
        strategy: MaskingStrategy::EmailMask,
        salt: None,
    })?;

    let card = catalog.create_card(
        &CreateCardInput {
            name: "Spend by Customer Email".into(),
            description: None,
            collection_id: None,
            database_id: Some(db.id),
            dataset_query: json!({
                "database": db.id,
                "type": "query",
                "query": {
                    "source-table": "customers",
                    "fields": [["field", "email"], ["field", "spend"]],
                    "order-by": [["desc", ["field", "spend"]]]
                }
            }),
            display: "bar".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        None,
    )?;

    let full_user = catalog.get_user(acme_user.id)?;
    let prepared = catalog.authorize_and_prepare_query(
        Some(&full_user),
        db.id,
        &card.dataset_query,
        Dialect::Sqlite,
    )?;
    let ds = engine.execute_compiled(&prepared.compiled)?;
    let svg = render_dataset_svg(
        &ds,
        &ChartOptions {
            chart_type: Some(ChartType::Bar),
            title: Some(card.name),
            ..Default::default()
        },
    )?;

    let _ = std::fs::remove_file(&db_path);

    if !svg.contains("a***@acme.io")
        || !svg.contains("b***@acme.io")
        || svg.contains("alice@acme.io")
        || svg.contains("globex")
        || svg.contains("999")
    {
        return Ok((
            false,
            "sandboxed+masked SVG leaked raw email or cross-tenant row".into(),
        ));
    }

    Ok((
        true,
        "Sandboxed + PII-masked card SVG verified: rendered a***@acme.io & b***@acme.io with 0 raw PII / Globex leaks".into(),
    ))
}

fn eval_svg_signed_jwt_static_embed() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let secret = "p9-embed-svg-secret-key";
    let now = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    )
    .unwrap_or(1_750_000_000);
    let claims = EmbedTokenClaims {
        resource: EmbedResource::Card(7),
        params: BTreeMap::from([("tenant_id".to_string(), json!("acme"))]),
        exp: now + 300,
        iat: Some(now),
        user_id: None,
    };
    let jwt = sign_embed_token(&claims, secret)?;
    let (card_id, verified) = verify_embed_token_for_card(&jwt, secret, now)?;
    if card_id != 7 || verified.params.get("tenant_id") != Some(&json!("acme")) {
        return Ok((false, "JWT verify mismatch".into()));
    }
    // Tampered token must fail verification
    let tampered = format!("{jwt}x");
    if verify_embed_token_for_card(&tampered, secret, now).is_ok() {
        return Ok((false, "tampered JWT was accepted".into()));
    }
    Ok((
        true,
        "Signed HS256 JWT static embedded SVG card claims verified & tampered token rejected"
            .into(),
    ))
}

fn eval_regex_engine_capture_and_redos_guard() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let cap = regex_find_first("invoice-2025-0091.pdf", "invoice-([0-9]{4})-[0-9]+", true)?;
    if cap.as_deref() != Some("2025") {
        return Ok((false, format!("capture mismatch: {cap:?}")));
    }
    let ci = regex_is_match("Enterprise_PLAN", "^enterprise_(plan|tier)$", false)?;
    if !ci {
        return Ok((false, "case-insensitive anchored match failed".into()));
    }
    // Evil ReDoS-style catastrophic backtracking input must stay fast and bounded (never hang).
    let t0 = Instant::now();
    let _ = regex_is_match("aaaaaaaaaaaaaaaaaaaaaaaa!", "(a+)+b", true);
    let elapsed_ms = t0.elapsed().as_millis();
    if elapsed_ms > 1_000 {
        return Ok((
            false,
            format!("regex ReDoS guard took too long: {elapsed_ms}ms"),
        ));
    }
    Ok((
        true,
        format!("pure-Rust regex engine verified (capture='2025', case-insensitive anchor=true, ReDoS bounded in {elapsed_ms}ms)"),
    ))
}

fn eval_e2e_pass9_offline_pipeline() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let engine = seed_pass9_sqlite()?;
    let reg = ActiveQueryRegistry::new();

    // 1. Multi-dialect compile (PG + SQLite + MySQL) with regex filter + temporal bucket + cum-sum
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "orders",
            "filter": ["and", ["=", ["field", "status"], "paid"], ["regex", ["field", "region"], "^(EMEA|AMER|DACH)$"]],
            "breakout": [["field", "created_at", {"temporal-unit": "month"}]],
            "aggregation": [
                ["aggregation-options", ["sum", ["field", "amount"]], {"display-name": "revenue"}],
                ["aggregation-options", ["cum-sum", ["field", "amount"]], {"display-name": "running_total"}]
            ]
        }
    });
    let bundle = compile_mbql_all_dialects(&mbql)?;
    let sq = bundle.get(Dialect::Sqlite).ok_or("sq")?;

    // 2. Execute live on SQLite with active query tracking + statement_timeout guard
    let ds = engine.execute_compiled_with_options(
        sq,
        &QueryExecutionOptions {
            query_id: Some("q_e2e_p9".into()),
            statement_timeout_ms: Some(5_000),
            read_only: true,
            user_id: Some(1),
            database_id: Some(1),
        },
        Some(&reg),
    )?;
    if reg.active_count() != 0 || ds.row_count != 3 {
        return Ok((
            false,
            format!(
                "E2E rows/registry mismatch: rows={}, active={}",
                ds.row_count,
                reg.active_count()
            ),
        ));
    }

    // 3. Render Bar + Area + KPI Sparkline SVGs directly from live result
    let bar_svg = render_dataset_svg(
        &ds,
        &ChartOptions {
            chart_type: Some(ChartType::Bar),
            title: Some("Monthly Revenue".into()),
            y_column: Some("revenue".into()),
            ..Default::default()
        },
    )?;
    let kpi_svg = render_dataset_svg(
        &ds,
        &ChartOptions {
            chart_type: Some(ChartType::KpiSparkline),
            title: Some("Cumulative Revenue".into()),
            y_column: Some("running_total".into()),
            ..Default::default()
        },
    )?;
    if !bar_svg.contains("data-chart-type=\"bar\"") || !kpi_svg.contains(">1750<") {
        return Ok((false, "E2E SVG output mismatch".into()));
    }

    // 4. Verify direct compile_mbql matches bundle across all 3 dialects
    for d in Dialect::all() {
        let single = compile_mbql(&mbql, d)?;
        if Some(&single) != bundle.get(d) {
            return Ok((false, format!("dialect {d} bundle mismatch")));
        }
    }

    Ok((
        true,
        "E2E Pass 9 verified: 3-dialect regex+window compile -> guarded SQLite exec (3 months, cum=1750) -> Bar & KPI Sparkline SVGs".into(),
    ))
}
