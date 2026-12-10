use metabase_rs_core::{
    analyze_native_sql, apply_drill_through, apply_mbql_sandboxes,
    apply_parameters_to_dataset_query, build_drill_through_query, build_query_cache_key,
    compile_dataset_request, compile_mbql, compile_mbql_to_postgres, compile_native_sql,
    compile_native_template, constant_time_eq, dataset_to_csv, dataset_to_csv_with_options,
    dataset_to_json, dataset_to_xlsx, dataset_to_xlsx_with_options, decode_pg_date,
    decode_pg_numeric, decode_pg_timestamp_micros, decode_pg_uuid, encode_pg_date,
    encode_pg_numeric, encode_pg_timestamp_micros, encode_pg_uuid, evaluate_alert,
    excel_col_letter, extract_mbql_tables, hash_password, hash_session_token,
    pg_type_name_to_base_type, resolve_mbql_ids, sanitize_spreadsheet_cell,
    validate_json_nesting_depth, verify_password, verify_session_token_hash,
    wrap_native_sql_with_sandboxes, ActiveSandbox, AddDashcardInput, AlertChannelType,
    AlertConditionType, Catalog, CreateAlertInput, CreateCardInput, CreateDashboardInput,
    DatasetColumn, DatasetData, DatasetResponse, Dialect, DrillThroughAction, ExportOptions,
    GoalComparison, HttpWebhookSink, NativeForm, NativeParamType, ParameterMapping,
    PermissionLevel, PostgresConfig, QueryCache, QueryError, RecordingSink, SqlValue, SqliteEngine,
    TableSandboxPolicy, TemplateTag, TemporalUnit,
};
use proptest::prelude::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::time::Duration;

fn seed_sales_db() -> SqliteEngine {
    let engine = SqliteEngine::in_memory().expect("in-memory sqlite");
    engine
        .execute_batch(
            r#"
            CREATE TABLE users (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                tier TEXT NOT NULL,
                country TEXT NOT NULL
            );
            CREATE TABLE orders (
                id INTEGER PRIMARY KEY,
                user_id INTEGER NOT NULL,
                status TEXT NOT NULL,
                revenue REAL NOT NULL,
                cost REAL NOT NULL,
                note TEXT,
                created_at TEXT NOT NULL
            );
            INSERT INTO users (id, name, tier, country) VALUES
                (1, 'Alice, Inc.', 'enterprise', 'FR'),
                (2, 'Bob "Builder"', 'pro', 'US'),
                (3, 'Charlie', 'free', 'DE');
            INSERT INTO orders (id, user_id, status, revenue, cost, note, created_at) VALUES
                (101, 1, 'paid', 200.0, 50.0, 'priority, rush', '2025-01-15'),
                (102, 1, 'paid', 300.0, 100.0, NULL, '2025-02-10'),
                (103, 2, 'paid', 150.0, 60.0, 'repeat "vip"', '2025-02-20'),
                (104, 2, 'refunded', 80.0, 20.0, 'cancelled', '2025-03-05'),
                (105, 3, 'paid', 50.0, 10.0, NULL, '2025-04-01');
            "#,
        )
        .expect("seed db");
    engine
}

#[test]
fn mbql_multi_dialect_quoting_and_placeholders() {
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "orders",
            "fields": [["field", "id"], ["field", "total"]],
            "filter": ["and", ["=", ["field", "status"], "paid"], [">=", ["field", "total"], 100]],
            "limit": 10
        }
    });

    let pg = compile_mbql(&mbql, Dialect::Postgres).expect("pg");
    assert_eq!(
        pg.sql,
        r#"SELECT "id", "total" FROM "orders" WHERE ("status" = $1 AND "total" >= $2) LIMIT 10"#
    );
    assert_eq!(
        pg.params,
        vec![SqlValue::Text("paid".into()), SqlValue::Int(100)]
    );

    let sqlite = compile_mbql(&mbql, Dialect::Sqlite).expect("sqlite");
    assert_eq!(
        sqlite.sql,
        r#"SELECT "id", "total" FROM "orders" WHERE ("status" = ? AND "total" >= ?) LIMIT 10"#
    );
    assert_eq!(sqlite.params, pg.params);

    let mysql = compile_mbql(&mbql, Dialect::Mysql).expect("mysql");
    assert_eq!(
        mysql.sql,
        "SELECT `id`, `total` FROM `orders` WHERE (`status` = ? AND `total` >= ?) LIMIT 10"
    );
    assert_eq!(mysql.params, pg.params);
}

#[test]
fn mbql_escapes_embedded_quotes_in_identifiers() {
    let mbql = json!({
        "query": {
            "source-table": "weird\"table`name",
            "fields": [["field", "col\"1"]]
        }
    });
    let pg = compile_mbql(&mbql, Dialect::Postgres).expect("pg");
    assert_eq!(pg.sql, r#"SELECT "col""1" FROM "weird""table`name""#);

    let mysql = compile_mbql(&mbql, Dialect::Mysql).expect("mysql");
    assert_eq!(mysql.sql, "SELECT `col\"1` FROM `weird\"table``name`");
}

#[test]
fn mbql_nested_source_query_preserves_parameter_order() {
    let mbql = json!({
        "type": "query",
        "query": {
            "source-query": {
                "source-table": "orders",
                "fields": [["field", "user_id"], ["field", "revenue"]],
                "filter": ["=", ["field", "status"], "paid"]
            },
            "aggregation": [["sum", ["field", "revenue"]]],
            "breakout": [["field", "user_id"]],
            "filter": [">", ["field", "revenue"], 100],
            "order-by": [["desc", ["aggregation", 0]]],
            "limit": 5
        }
    });

    let pg = compile_mbql_to_postgres(&mbql).expect("pg");
    assert_eq!(
        pg.sql,
        r#"SELECT "user_id", SUM("revenue") AS "sum" FROM (SELECT "user_id", "revenue" FROM "orders" WHERE "status" = $1) AS "source" WHERE "revenue" > $2 GROUP BY "user_id" ORDER BY "sum" DESC LIMIT 5"#
    );
    assert_eq!(
        pg.params,
        vec![SqlValue::Text("paid".into()), SqlValue::Int(100)]
    );
}

#[test]
fn mbql_all_join_strategies_and_aliases() {
    let mbql = json!({
        "query": {
            "source-table": "orders",
            "fields": [
                ["field", "id"],
                ["field", "name", {"join-alias": "u"}],
                ["field", "plan", {"join-alias": "s"}],
                ["field", "code", {"join-alias": "c"}],
                ["field", "region", {"join-alias": "r"}]
            ],
            "joins": [
                {
                    "strategy": "left-join",
                    "source-table": "users",
                    "alias": "u",
                    "condition": ["=", ["field", "user_id"], ["field", "id", {"join-alias": "u"}]]
                },
                {
                    "strategy": "inner-join",
                    "source-table": "subscriptions",
                    "alias": "s",
                    "condition": ["=", ["field", "user_id"], ["field", "user_id", {"join-alias": "s"}]]
                },
                {
                    "strategy": "right-join",
                    "source-table": "coupons",
                    "alias": "c",
                    "condition": ["=", ["field", "coupon_id"], ["field", "id", {"join-alias": "c"}]]
                },
                {
                    "strategy": "full-join",
                    "source-table": "regions",
                    "alias": "r",
                    "condition": ["=", ["field", "region_id"], ["field", "id", {"join-alias": "r"}]]
                }
            ]
        }
    });

    let compiled = compile_mbql(&mbql, Dialect::Postgres).expect("joins");
    assert!(compiled
        .sql
        .contains(r#"LEFT JOIN "users" AS "u" ON "orders"."user_id" = "u"."id""#));
    assert!(compiled
        .sql
        .contains(r#"INNER JOIN "subscriptions" AS "s" ON "orders"."user_id" = "s"."user_id""#));
    assert!(compiled
        .sql
        .contains(r#"RIGHT JOIN "coupons" AS "c" ON "orders"."coupon_id" = "c"."id""#));
    assert!(compiled
        .sql
        .contains(r#"FULL OUTER JOIN "regions" AS "r" ON "orders"."region_id" = "r"."id""#));
}

#[test]
fn mbql_rejects_unknown_join_alias() {
    let mbql = json!({
        "query": {
            "source-table": "orders",
            "fields": [["field", "name", {"join-alias": "ghost"}]],
            "joins": [{
                "strategy": "left-join",
                "source-table": "users",
                "alias": "u",
                "condition": ["=", ["field", "user_id"], ["field", "id", {"join-alias": "u"}]]
            }]
        }
    });
    let err = compile_mbql(&mbql, Dialect::Postgres).expect_err("unknown alias");
    assert!(matches!(err, QueryError::InvalidMbql(_)));
}

#[test]
fn mbql_all_filter_operators_parameterized() {
    let mbql = json!({
        "query": {
            "source-table": "events",
            "filter": [
                "and",
                ["=", ["field", "kind"], "click", "view"],
                ["!=", ["field", "env"], "dev"],
                ["<", ["field", "latency"], 500],
                ["<=", ["field", "retries"], 3],
                [">", ["field", "score"], 0.5],
                [">=", ["field", "age"], 18],
                ["between", ["field", "created_at"], "2025-01-01", "2025-12-31"],
                ["is-null", ["field", "deleted_at"]],
                ["not-null", ["field", "user_id"]],
                ["contains", ["field", "path"], "checkout", {"case-sensitive": false}],
                ["starts-with", ["field", "host"], "app."],
                ["ends-with", ["field", "email"], "@example.com"],
                ["or", ["=", ["field", "vip"], true], ["not", ["=", ["field", "blocked"], true]]]
            ]
        }
    });

    let pg = compile_mbql(&mbql, Dialect::Postgres).expect("pg filters");
    assert!(pg.sql.contains(r#""kind" IN ($1, $2)"#));
    assert!(pg.sql.contains(r#""env" != $3"#));
    assert!(pg.sql.contains(r#""latency" < $4"#));
    assert!(pg.sql.contains(r#""retries" <= $5"#));
    assert!(pg.sql.contains(r#""score" > $6"#));
    assert!(pg.sql.contains(r#""age" >= $7"#));
    assert!(pg.sql.contains(r#""created_at" BETWEEN $8 AND $9"#));
    assert!(pg.sql.contains(r#""deleted_at" IS NULL"#));
    assert!(pg.sql.contains(r#""user_id" IS NOT NULL"#));
    assert!(pg.sql.contains(r#""path" ILIKE $10"#));
    assert!(pg.sql.contains(r#""host" LIKE $11"#));
    assert!(pg.sql.contains(r#""email" LIKE $12"#));
    assert!(pg.sql.contains(r#"NOT ("blocked" = $14)"#));
    assert_eq!(pg.params.len(), 14);
    assert_eq!(pg.params[9], SqlValue::Text("%checkout%".into()));
    assert_eq!(pg.params[10], SqlValue::Text("app.%".into()));
    assert_eq!(pg.params[11], SqlValue::Text("%@example.com".into()));
}

#[test]
fn mbql_equals_and_not_equals_null_semantics() {
    let mbql = json!({
        "query": {
            "source-table": "orders",
            "filter": [
                "and",
                ["=", ["field", "note"], null],
                ["!=", ["field", "user_id"], null],
                ["=", ["field", "tag"], "a", null]
            ]
        }
    });
    let compiled = compile_mbql(&mbql, Dialect::Sqlite).expect("null eq");
    assert_eq!(
        compiled.sql,
        r#"SELECT * FROM "orders" WHERE ("note" IS NULL AND "user_id" IS NOT NULL AND ("tag" IN (?) OR "tag" IS NULL))"#
    );
    assert_eq!(compiled.params, vec![SqlValue::Text("a".into())]);
}

#[test]
fn mbql_temporal_breakouts_all_dialects() {
    for unit in ["day", "week", "month", "quarter", "year"] {
        let mbql = json!({
            "query": {
                "source-table": "orders",
                "aggregation": [["count"]],
                "breakout": [["field", "created_at", {"temporal-unit": unit}]]
            }
        });
        let pg = compile_mbql(&mbql, Dialect::Postgres).expect("pg");
        assert!(pg
            .sql
            .contains(&format!("DATE_TRUNC('{unit}', \"created_at\")")));

        let sqlite = compile_mbql(&mbql, Dialect::Sqlite).expect("sqlite");
        assert!(sqlite.sql.contains("strftime"));

        let mysql = compile_mbql(&mbql, Dialect::Mysql).expect("mysql");
        assert!(mysql.sql.contains("`created_at`"));
    }
}

#[test]
fn mbql_aggregations_and_display_names() {
    let mbql = json!({
        "query": {
            "source-table": "orders",
            "breakout": [["field", "country"]],
            "aggregation": [
                ["aggregation-options", ["count"], {"display-name": "Order Count"}],
                ["aggregation-options", ["sum", ["field", "revenue"]], {"display-name": "Gross Revenue"}],
                ["avg", ["field", "revenue"]],
                ["min", ["field", "revenue"]],
                ["max", ["field", "revenue"]],
                ["distinct", ["field", "user_id"]],
                ["cum-sum", ["field", "revenue"]],
                ["cum-count"]
            ]
        }
    });

    let pg = compile_mbql(&mbql, Dialect::Postgres).expect("aggs");
    assert!(pg.sql.contains(r#"COUNT(*) AS "Order Count""#));
    assert!(pg.sql.contains(r#"SUM("revenue") AS "Gross Revenue""#));
    assert!(pg.sql.contains(r#"AVG("revenue") AS "avg""#));
    assert!(pg.sql.contains(r#"MIN("revenue") AS "min""#));
    assert!(pg.sql.contains(r#"MAX("revenue") AS "max""#));
    assert!(pg
        .sql
        .contains(r#"COUNT(DISTINCT "user_id") AS "count_distinct""#));
    assert!(pg.sql.contains(
        r#"SUM(SUM("revenue")) OVER (ORDER BY "country" ROWS UNBOUNDED PRECEDING) AS "cum_sum""#
    ));
    assert!(pg.sql.contains(
        r#"SUM(COUNT(*)) OVER (ORDER BY "country" ROWS UNBOUNDED PRECEDING) AS "cum_count""#
    ));
}

#[test]
fn mbql_calculated_expressions_arithmetic_and_cycles() {
    let mbql = json!({
        "query": {
            "source-table": "orders",
            "expressions": {
                "margin": ["-", ["field", "revenue"], ["field", "cost"]],
                "margin_pct": ["*", ["/", ["expression", "margin"], ["field", "revenue"]], 100]
            },
            "fields": [["field", "id"], ["expression", "margin"], ["expression", "margin_pct"]],
            "filter": [">", ["expression", "margin"], 50],
            "order-by": [["desc", ["expression", "margin_pct"]]]
        }
    });

    let sqlite = compile_mbql(&mbql, Dialect::Sqlite).expect("exprs");
    assert!(sqlite.sql.contains(r#"("revenue" - "cost") AS "margin""#));
    assert!(sqlite
        .sql
        .contains(r#"((CAST(("revenue" - "cost") AS REAL) / "revenue") * 100) AS "margin_pct""#));
    assert!(sqlite.sql.contains(r#"WHERE ("revenue" - "cost") > ?"#));
    assert_eq!(sqlite.params, vec![SqlValue::Int(50)]);

    // Cyclic expression must error cleanly instead of recursing forever
    let cyclic = json!({
        "query": {
            "source-table": "orders",
            "expressions": {
                "a": ["+", ["expression", "b"], 1],
                "b": ["+", ["expression", "a"], 1]
            },
            "fields": [["expression", "a"]]
        }
    });
    let err = compile_mbql(&cyclic, Dialect::Sqlite).expect_err("cycle");
    assert!(err.to_string().contains("cyclic"));
}

#[test]
fn mbql_sqli_payload_is_never_interpolated() {
    let payload = "paid' OR '1'='1; DROP TABLE orders; --";
    let mbql = json!({
        "query": {
            "source-table": "orders",
            "filter": ["=", ["field", "status"], payload]
        }
    });
    for dialect in [Dialect::Postgres, Dialect::Sqlite, Dialect::Mysql] {
        let compiled = compile_mbql(&mbql, dialect).expect("compile");
        assert!(!compiled.sql.contains("DROP TABLE"));
        assert!(!compiled.sql.contains("'1'='1"));
        assert_eq!(compiled.params, vec![SqlValue::Text(payload.into())]);
    }
}

#[test]
fn native_optional_clauses_drop_if_any_var_missing() {
    let tpl = "SELECT * FROM orders WHERE 1=1 [[AND created_at >= {{start}} AND created_at <= {{end}}]] [[AND status = {{status}}]]";
    let mut tags = BTreeMap::new();
    tags.insert(
        "start".into(),
        TemplateTag {
            name: "start".into(),
            param_type: Some(NativeParamType::Date),
            required: None,
            default: None,
            dimension: None,
            table: None,
        },
    );
    tags.insert(
        "end".into(),
        TemplateTag {
            name: "end".into(),
            param_type: Some(NativeParamType::Date),
            required: None,
            default: None,
            dimension: None,
            table: None,
        },
    );
    tags.insert(
        "status".into(),
        TemplateTag {
            name: "status".into(),
            param_type: Some(NativeParamType::Text),
            required: None,
            default: None,
            dimension: None,
            table: None,
        },
    );

    // Only `start` provided (missing `end`) -> entire date range clause MUST be dropped!
    let mut vars = BTreeMap::new();
    vars.insert("start".into(), json!("2025-01-01"));
    vars.insert("status".into(), json!("paid"));

    let compiled = compile_native_sql(tpl, &vars, &tags, Dialect::Postgres).expect("partial");
    assert_eq!(
        compiled.sql,
        "SELECT * FROM orders WHERE 1=1 AND status = $1"
    );
    assert_eq!(compiled.params, vec![SqlValue::Text("paid".into())]);

    // Both `start` and `end` provided -> clause kept and both bound!
    vars.insert("end".into(), json!("2025-03-31"));
    let compiled2 = compile_native_sql(tpl, &vars, &tags, Dialect::Postgres).expect("full");
    assert_eq!(
        compiled2.sql,
        "SELECT * FROM orders WHERE 1=1 AND created_at >= $1 AND created_at <= $2 AND status = $3"
    );
    assert_eq!(
        compiled2.params,
        vec![
            SqlValue::Text("2025-01-01".into()),
            SqlValue::Text("2025-03-31".into()),
            SqlValue::Text("paid".into()),
        ]
    );
}

#[test]
fn native_type_coercion_number_text_date_and_validation() {
    let tpl = "SELECT * FROM orders WHERE revenue >= {{min_rev}} AND created_at >= {{since}} AND status = {{status}}";
    let mut tags = BTreeMap::new();
    tags.insert(
        "min_rev".into(),
        TemplateTag {
            name: "min_rev".into(),
            param_type: Some(NativeParamType::Number),
            required: Some(true),
            default: None,
            dimension: None,
            table: None,
        },
    );
    tags.insert(
        "since".into(),
        TemplateTag {
            name: "since".into(),
            param_type: Some(NativeParamType::Date),
            required: Some(true),
            default: None,
            dimension: None,
            table: None,
        },
    );
    tags.insert(
        "status".into(),
        TemplateTag {
            name: "status".into(),
            param_type: Some(NativeParamType::Text),
            required: Some(true),
            default: None,
            dimension: None,
            table: None,
        },
    );

    let mut vars = BTreeMap::new();
    vars.insert("min_rev".into(), json!("150.5"));
    vars.insert("since".into(), json!("2025-02-01"));
    vars.insert("status".into(), json!(42));

    let res = compile_native_sql(tpl, &vars, &tags, Dialect::Sqlite).expect("coerced");
    assert_eq!(
        res.sql,
        "SELECT * FROM orders WHERE revenue >= ? AND created_at >= ? AND status = ?"
    );
    assert_eq!(
        res.params,
        vec![
            SqlValue::Float(150.5),
            SqlValue::Text("2025-02-01".into()),
            SqlValue::Text("42".into()),
        ]
    );

    // Invalid number rejected
    vars.insert("min_rev".into(), json!("100 OR 1=1"));
    assert!(matches!(
        compile_native_sql(tpl, &vars, &tags, Dialect::Sqlite),
        Err(QueryError::InvalidParamType { .. })
    ));

    // Invalid date rejected (Feb 29 on non-leap year)
    vars.insert("min_rev".into(), json!(100));
    vars.insert("since".into(), json!("2025-02-29"));
    assert!(matches!(
        compile_native_sql(tpl, &vars, &tags, Dialect::Sqlite),
        Err(QueryError::InvalidParamType { .. })
    ));

    // Valid leap-year date accepted
    vars.insert("since".into(), json!("2024-02-29T12:30:00Z"));
    assert!(compile_native_sql(tpl, &vars, &tags, Dialect::Sqlite).is_ok());
}

#[test]
fn native_required_param_missing_and_default_fallback() {
    let tpl = "SELECT * FROM orders WHERE status = {{status}}";
    let err = compile_native_sql(tpl, &BTreeMap::new(), &BTreeMap::new(), Dialect::Postgres)
        .expect_err("missing");
    assert!(matches!(err, QueryError::MissingRequiredParam(ref s) if s == "status"));

    let mut tags = BTreeMap::new();
    tags.insert(
        "status".into(),
        TemplateTag {
            name: "status".into(),
            param_type: Some(NativeParamType::Text),
            required: Some(true),
            default: Some(json!("paid")),
            dimension: None,
            table: None,
        },
    );
    let ok = compile_native_sql(tpl, &BTreeMap::new(), &tags, Dialect::Postgres).expect("default");
    assert_eq!(ok.params, vec![SqlValue::Text("paid".into())]);
}

#[test]
fn native_whitespace_normalization_preserves_sql_string_literals() {
    let mut vars = BTreeMap::new();
    vars.insert("x".into(), "ok".into());
    let res = compile_native_template(
        "SELECT 'keep   spaces' AS lbl FROM t WHERE 1=1 [[AND a = {{missing}}]] [[AND b = {{x}}]]",
        &vars,
    )
    .expect("compiled");
    assert_eq!(
        res.sql,
        "SELECT 'keep   spaces' AS lbl FROM t WHERE 1=1 AND b = $1"
    );
}

#[test]
fn live_sqlite_mbql_aggregation_and_dataset_contract() {
    let engine = seed_sales_db();
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "orders",
            "filter": ["=", ["field", "status"], "paid"],
            "breakout": [["field", "user_id"]],
            "aggregation": [
                ["aggregation-options", ["count"], {"display-name": "order_count"}],
                ["aggregation-options", ["sum", ["field", "revenue"]], {"display-name": "total_revenue"}]
            ],
            "order-by": [["desc", ["aggregation", 1]]]
        }
    });

    let resp = engine.execute_mbql(&mbql).expect("execute");
    assert_eq!(resp.status, "completed");
    assert_eq!(resp.row_count, 3);
    let col_names: Vec<&str> = resp.data.cols.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(col_names, vec!["user_id", "order_count", "total_revenue"]);
    assert_eq!(
        resp.data.rows,
        vec![
            vec![json!(1), json!(2), json!(500.0)],
            vec![json!(2), json!(1), json!(150.0)],
            vec![json!(3), json!(1), json!(50.0)],
        ]
    );
}

#[test]
fn live_sqlite_joins_and_calculated_margin_expression() {
    let engine = seed_sales_db();
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "orders",
            "joins": [{
                "strategy": "inner-join",
                "source-table": "users",
                "alias": "u",
                "condition": ["=", ["field", "user_id"], ["field", "id", {"join-alias": "u"}]]
            }],
            "expressions": {
                "margin": ["-", ["field", "revenue"], ["field", "cost"]]
            },
            "filter": ["=", ["field", "status"], "paid"],
            "breakout": [["field", "country", {"join-alias": "u"}]],
            "aggregation": [
                ["aggregation-options", ["sum", ["expression", "margin"]], {"display-name": "Total Margin"}]
            ],
            "order-by": [["desc", ["aggregation", 0]]]
        }
    });

    let resp = engine.execute_mbql(&mbql).expect("join exec");
    assert_eq!(resp.row_count, 3);
    assert_eq!(resp.data.cols[1].display_name, "Total Margin");
    assert_eq!(
        resp.data.rows,
        vec![
            vec![json!("FR"), json!(350.0)],
            vec![json!("US"), json!(90.0)],
            vec![json!("DE"), json!(40.0)],
        ]
    );
}

#[test]
fn live_sqlite_nested_source_query_temporal_and_cumulative() {
    let engine = seed_sales_db();
    let mbql = json!({
        "type": "query",
        "query": {
            "source-query": {
                "source-table": "orders",
                "fields": [["field", "created_at"], ["field", "revenue"]],
                "filter": ["=", ["field", "status"], "paid"]
            },
            "breakout": [["field", "created_at", {"temporal-unit": "month"}]],
            "aggregation": [
                ["sum", ["field", "revenue"]],
                ["cum-sum", ["field", "revenue"]],
                ["cum-count"]
            ],
            "order-by": [["asc", ["field", "created_at", {"temporal-unit": "month"}]]]
        }
    });

    let resp = engine.execute_mbql(&mbql).expect("cum exec");
    assert_eq!(resp.row_count, 3);
    assert_eq!(
        resp.data.rows,
        vec![
            vec![json!("2025-01-01"), json!(200.0), json!(200.0), json!(1)],
            vec![json!("2025-02-01"), json!(450.0), json!(650.0), json!(3)],
            vec![json!("2025-04-01"), json!(50.0), json!(700.0), json!(4)],
        ]
    );
}

#[test]
fn live_sqlite_temporal_quarter_and_week_execution() {
    let engine = seed_sales_db();
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "orders",
            "filter": ["=", ["field", "status"], "paid"],
            "breakout": [["field", "created_at", {"temporal-unit": "quarter"}]],
            "aggregation": [["count"], ["sum", ["field", "revenue"]]],
            "order-by": [["asc", ["field", "created_at", {"temporal-unit": "quarter"}]]]
        }
    });

    let resp = engine.execute_mbql(&mbql).expect("quarter exec");
    assert_eq!(
        resp.data.rows,
        vec![
            vec![json!("2025-Q1"), json!(3), json!(650.0)],
            vec![json!("2025-Q2"), json!(1), json!(50.0)],
        ]
    );
}

#[test]
fn live_sqlite_native_dataset_request_and_sqli_defense() {
    let engine = seed_sales_db();
    let req = json!({
        "type": "native",
        "native": {
            "query": "SELECT id, status, revenue FROM orders WHERE 1=1 [[AND status = {{status}}]] [[AND revenue >= {{min_rev}} AND created_at >= {{since}}]] ORDER BY id ASC",
            "template-tags": {
                "status": {"name": "status", "type": "text"},
                "min_rev": {"name": "min_rev", "type": "number"},
                "since": {"name": "since", "type": "date"}
            }
        },
        "parameters": [
            {"target": ["variable", ["template-tag", "status"]], "value": "paid"},
            {"target": ["variable", ["template-tag", "min_rev"]], "value": "200"},
            {"target": ["variable", ["template-tag", "since"]], "value": "2025-02-01"}
        ]
    });

    let resp = engine.execute_dataset_request(&req).expect("native exec");
    assert_eq!(resp.row_count, 1);
    assert_eq!(
        resp.data.rows,
        vec![vec![json!(102), json!("paid"), json!(300.0)]]
    );

    // Adversarial SQL injection in `status` returns 0 rows instead of dumping table
    let sqli_req = json!({
        "type": "native",
        "native": {
            "query": "SELECT id FROM orders WHERE status = {{status}}",
            "template-tags": {
                "status": {"name": "status", "type": "text"}
            }
        },
        "parameters": [
            {"target": ["variable", ["template-tag", "status"]], "value": "paid' OR '1'='1"}
        ]
    });
    let sqli_resp = engine
        .execute_dataset_request(&sqli_req)
        .expect("sqli safe");
    assert_eq!(sqli_resp.row_count, 0);
}

#[test]
fn streaming_csv_and_json_exporters_handle_escaping_and_nulls() {
    let engine = seed_sales_db();
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "orders",
            "joins": [{
                "strategy": "inner-join",
                "source-table": "users",
                "alias": "u",
                "condition": ["=", ["field", "user_id"], ["field", "id", {"join-alias": "u"}]]
            }],
            "fields": [
                ["field", "id"],
                ["field", "name", {"join-alias": "u"}],
                ["field", "note"]
            ],
            "filter": ["=", ["field", "status"], "paid"],
            "order-by": [["asc", ["field", "id"]]],
            "limit": 3
        }
    });

    let resp = engine.execute_mbql(&mbql).expect("exec");
    let csv = dataset_to_csv(&resp).expect("csv");
    let expected_csv = concat!(
        "id,name,note\n",
        "101,\"Alice, Inc.\",\"priority, rush\"\n",
        "102,\"Alice, Inc.\",\n",
        "103,\"Bob \"\"Builder\"\"\",\"repeat \"\"vip\"\"\"\n"
    );
    assert_eq!(csv, expected_csv);

    let exported_json = dataset_to_json(&resp).expect("json export");
    let parsed: Value = serde_json::from_str(&exported_json).expect("valid json");
    assert_eq!(
        parsed,
        json!([
            {"id": 101, "name": "Alice, Inc.", "note": "priority, rush"},
            {"id": 102, "name": "Alice, Inc.", "note": null},
            {"id": 103, "name": "Bob \"Builder\"", "note": "repeat \"vip\""}
        ])
    );
}

#[test]
fn dialect_parsing_and_error_handling() {
    assert_eq!(Dialect::from_name("postgres").ok(), Some(Dialect::Postgres));
    assert_eq!(
        Dialect::from_name("PostgreSQL").ok(),
        Some(Dialect::Postgres)
    );
    assert_eq!(Dialect::from_name("sqlite").ok(), Some(Dialect::Sqlite));
    assert_eq!(Dialect::from_name("mysql").ok(), Some(Dialect::Mysql));
    assert!(matches!(
        Dialect::from_name("oracle"),
        Err(QueryError::UnsupportedDialect(_))
    ));
}

#[test]
fn compile_dataset_request_auto_detects_mbql_vs_native() {
    let mbql_req = json!({
        "type": "query",
        "query": {"source-table": "orders", "limit": 5}
    });
    let c1 = compile_dataset_request(&mbql_req, Dialect::Postgres).expect("mbql");
    assert_eq!(c1.sql, r#"SELECT * FROM "orders" LIMIT 5"#);

    let native_req = json!({
        "type": "native",
        "native": {"query": "SELECT 1 WHERE a = {{a}}"},
        "params": {"a": 7}
    });
    let c2 = compile_dataset_request(&native_req, Dialect::Postgres).expect("native");
    assert_eq!(c2.sql, "SELECT 1 WHERE a = $1");
    assert_eq!(c2.params, vec![SqlValue::Int(7)]);
}

#[test]
fn mbql_depth_limit_prevents_stack_overflow() {
    let mut node = json!({"source-table": "orders"});
    for _ in 0..40 {
        node = json!({"source-query": node});
    }
    let err = compile_mbql(&json!({"query": node}), Dialect::Postgres).expect_err("too deep");
    assert!(err.to_string().contains("depth"));
}

#[test]
fn mbql_string_filters_live_sqlite_execution() {
    let engine = seed_sales_db();
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "users",
            "fields": [["field", "name"]],
            "filter": [
                "or",
                ["starts-with", ["field", "name"], "Alice"],
                ["ends-with", ["field", "name"], "lie"],
                ["contains", ["field", "name"], "builder", {"case-sensitive": false}]
            ],
            "order-by": [["asc", ["field", "id"]]]
        }
    });
    let resp = engine.execute_mbql(&mbql).expect("string filters");
    assert_eq!(resp.row_count, 3);
}

#[test]
fn mbql_duplicate_default_aggregation_aliases_are_deduplicated() {
    let mbql = json!({
        "query": {
            "source-table": "orders",
            "aggregation": [
                ["sum", ["field", "revenue"]],
                ["sum", ["field", "cost"]]
            ]
        }
    });
    let compiled = compile_mbql(&mbql, Dialect::Sqlite).expect("dedup");
    assert_eq!(
        compiled.sql,
        r#"SELECT SUM("revenue") AS "sum", SUM("cost") AS "sum_2" FROM "orders""#
    );
}

#[test]
fn mbql_filter_between_and_not_live_sqlite() {
    let engine = seed_sales_db();
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "orders",
            "fields": [["field", "id"]],
            "filter": [
                "and",
                ["between", ["field", "revenue"], 100.0, 250.0],
                ["not", ["=", ["field", "status"], "refunded"]]
            ],
            "order-by": [["asc", ["field", "id"]]]
        }
    });
    let resp = engine.execute_mbql(&mbql).expect("between+not");
    assert_eq!(resp.data.rows, vec![vec![json!(101)], vec![json!(103)]]);
}

#[test]
fn mbql_join_with_source_query_subquery() {
    let engine = seed_sales_db();
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "users",
            "joins": [{
                "strategy": "inner-join",
                "alias": "paid_totals",
                "source-query": {
                    "source-table": "orders",
                    "filter": ["=", ["field", "status"], "paid"],
                    "breakout": [["field", "user_id"]],
                    "aggregation": [["aggregation-options", ["sum", ["field", "revenue"]], {"display-name": "total_paid"}]]
                },
                "condition": ["=", ["field", "id"], ["field", "user_id", {"join-alias": "paid_totals"}]]
            }],
            "fields": [
                ["field", "country"],
                ["field", "total_paid", {"join-alias": "paid_totals"}]
            ],
            "filter": [">=", ["field", "total_paid", {"join-alias": "paid_totals"}], 150.0],
            "order-by": [["desc", ["field", "total_paid", {"join-alias": "paid_totals"}]]]
        }
    });
    let resp = engine.execute_mbql(&mbql).expect("join subquery");
    assert_eq!(
        resp.data.rows,
        vec![
            vec![json!("FR"), json!(500.0)],
            vec![json!("US"), json!(150.0)],
        ]
    );
}

#[test]
fn mbql_distinct_min_max_avg_live_sqlite() {
    let engine = seed_sales_db();
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "orders",
            "filter": ["=", ["field", "status"], "paid"],
            "aggregation": [
                ["distinct", ["field", "user_id"]],
                ["min", ["field", "revenue"]],
                ["max", ["field", "revenue"]],
                ["avg", ["field", "revenue"]]
            ]
        }
    });
    let resp = engine.execute_mbql(&mbql).expect("stats");
    assert_eq!(
        resp.data.rows,
        vec![vec![json!(3), json!(50.0), json!(300.0), json!(175.0)]]
    );
}

#[test]
fn mbql_order_by_out_of_bounds_aggregation_errors_cleanly() {
    let mbql = json!({
        "query": {
            "source-table": "orders",
            "aggregation": [["count"]],
            "order-by": [["desc", ["aggregation", 5]]]
        }
    });
    assert!(matches!(
        compile_mbql(&mbql, Dialect::Postgres),
        Err(QueryError::InvalidMbql(_))
    ));
}

#[test]
fn mbql_limit_and_offset_live_sqlite() {
    let engine = seed_sales_db();
    let mbql = json!({
        "query": {
            "source-table": "orders",
            "fields": [["field", "id"]],
            "order-by": [["asc", ["field", "id"]]],
            "limit": 2,
            "offset": 2
        }
    });
    let resp = engine.execute_mbql(&mbql).expect("limit offset");
    assert_eq!(resp.data.rows, vec![vec![json!(103)], vec![json!(104)]]);
}

#[test]
fn mbql_expressions_case_coalesce_concat_substring_datetime_diff() {
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "orders",
            "expressions": {
                "bucket": [
                    "case",
                    [
                        [[">=", ["field", "revenue"], 250], "high"],
                        [[">=", ["field", "revenue"], 100], "mid"]
                    ],
                    {"default": "low"}
                ],
                "safe_note": ["coalesce", ["field", "note"], "none"],
                "label": ["concat", ["field", "status"], "-", ["substring", ["field", "created_at"], 1, 7]],
                "days_since_jan1": ["datetime-diff", "2025-01-01", ["field", "created_at"], "day"]
            },
            "fields": [
                ["field", "id"],
                ["expression", "bucket"],
                ["expression", "safe_note"],
                ["expression", "label"],
                ["expression", "days_since_jan1"]
            ],
            "order-by": [["asc", ["field", "id"]]]
        }
    });

    let pg = compile_mbql(&mbql, Dialect::Postgres).expect("pg");
    assert!(pg.sql.contains("CASE WHEN"));
    assert!(pg.sql.contains("COALESCE("));
    assert!(pg.sql.contains("CONCAT("));
    assert!(pg.sql.contains("SUBSTRING("));
    assert!(pg.sql.contains("AS DATE"));

    let mysql = compile_mbql(&mbql, Dialect::Mysql).expect("mysql");
    assert!(mysql.sql.contains("TIMESTAMPDIFF(DAY,"));

    let engine = seed_sales_db();
    let resp = engine.execute_mbql(&mbql).expect("live sqlite exprs");
    assert_eq!(resp.row_count, 5);
    assert_eq!(
        resp.data.rows[0],
        vec![
            json!(101),
            json!("mid"),
            json!("priority, rush"),
            json!("paid-2025-01"),
            json!(14)
        ]
    );
    assert_eq!(
        resp.data.rows[1],
        vec![
            json!(102),
            json!("high"),
            json!("none"),
            json!("paid-2025-02"),
            json!(40)
        ]
    );
    assert_eq!(
        resp.data.rows[4],
        vec![
            json!(105),
            json!("low"),
            json!("none"),
            json!("paid-2025-04"),
            json!(90)
        ]
    );
}

#[test]
fn mbql_time_interval_relative_date_filters_all_dialects_and_live() {
    let last_30 = json!({
        "query": {
            "source-table": "orders",
            "fields": [["field", "id"]],
            "filter": ["time-interval", ["field", "created_at"], -30, "day"],
            "order-by": [["asc", ["field", "id"]]]
        }
    });
    let pg = compile_mbql(&last_30, Dialect::Postgres).expect("pg last 30");
    assert!(pg.sql.contains("CURRENT_DATE"));
    assert!(pg.sql.contains("INTERVAL '30 day'"));

    let mysql = compile_mbql(&last_30, Dialect::Mysql).expect("mysql last 30");
    assert!(mysql.sql.contains("DATE_SUB("));
    assert!(mysql.sql.contains("INTERVAL 30 DAY"));

    let cur_month_pg = compile_mbql(
        &json!({
            "query": {
                "source-table": "orders",
                "filter": ["time-interval", ["field", "created_at"], "current", "month"]
            }
        }),
        Dialect::Postgres,
    )
    .expect("pg current month");
    assert!(cur_month_pg
        .sql
        .contains("DATE_TRUNC('month', CURRENT_DATE)"));
    assert!(cur_month_pg.sql.contains("INTERVAL '1 month'"));

    // Deterministic live SQLite execution with `as-of` anchor
    let engine = seed_sales_db();
    let feb_current = json!({
        "query": {
            "source-table": "orders",
            "fields": [["field", "id"]],
            "filter": ["time-interval", ["field", "created_at"], "current", "month", {"as-of": "2025-02-15"}],
            "order-by": [["asc", ["field", "id"]]]
        }
    });
    let feb_res = engine.execute_mbql(&feb_current).expect("feb current");
    assert_eq!(feb_res.data.rows, vec![vec![json!(102)], vec![json!(103)]]);

    let last_30_live = json!({
        "query": {
            "source-table": "orders",
            "fields": [["field", "id"]],
            "filter": ["time-interval", ["field", "created_at"], -30, "day", {"as-of": "2025-03-10"}],
            "order-by": [["asc", ["field", "id"]]]
        }
    });
    let last_30_res = engine.execute_mbql(&last_30_live).expect("last 30 live");
    assert_eq!(
        last_30_res.data.rows,
        vec![vec![json!(102)], vec![json!(103)], vec![json!(104)]]
    );
}

#[test]
fn mbql_multi_stage_pipeline_compiles_to_ctes_and_executes() {
    let pipeline = json!({
        "type": "query",
        "stages": [
            {
                "source-table": "orders",
                "filter": ["=", ["field", "status"], "paid"],
                "breakout": [["field", "user_id"]],
                "aggregation": [
                    ["aggregation-options", ["sum", ["field", "revenue"]], {"display-name": "user_revenue"}],
                    ["aggregation-options", ["count"], {"display-name": "order_count"}]
                ]
            },
            {
                "filter": [">=", ["field", "user_revenue"], 100.0],
                "fields": [["field", "user_id"], ["field", "user_revenue"], ["field", "order_count"]],
                "order-by": [["desc", ["field", "user_revenue"]]]
            }
        ]
    });

    let pg = compile_mbql(&pipeline, Dialect::Postgres).expect("pg cte");
    assert!(pg.sql.starts_with(r#"WITH "stage_0" AS ("#));
    assert!(pg.sql.contains(r#"FROM "stage_0""#));
    assert_eq!(
        pg.params,
        vec![SqlValue::Text("paid".into()), SqlValue::Float(100.0)]
    );

    let tables = extract_mbql_tables(&pipeline);
    assert_eq!(tables.into_iter().collect::<Vec<_>>(), vec!["orders"]);

    let engine = seed_sales_db();
    let resp = engine.execute_mbql(&pipeline).expect("live cte");
    assert_eq!(
        resp.data.rows,
        vec![
            vec![json!(1), json!(500.0), json!(2)],
            vec![json!(2), json!(150.0), json!(1)],
        ]
    );

    // Drill-through onto the multi-stage pipeline
    let drilled = apply_drill_through(&pipeline, &[json!(["=", ["field", "user_id"], 1])], None)
        .expect("drill");
    let drilled_resp = engine.execute_mbql(&drilled).expect("live drilled");
    assert_eq!(
        drilled_resp.data.rows,
        vec![vec![json!(1), json!(500.0), json!(2)]]
    );
}

#[test]
fn catalog_introspection_auth_rbac_cards_and_dashboards() {
    let analytics = SqliteEngine::in_memory().expect("analytics");
    analytics
        .execute_batch(
            r#"
            CREATE TABLE accounts (
                id INTEGER PRIMARY KEY,
                email TEXT NOT NULL,
                country TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE invoices (
                id INTEGER PRIMARY KEY,
                account_id INTEGER NOT NULL REFERENCES accounts(id),
                status TEXT NOT NULL,
                amount REAL NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE secrets (
                id INTEGER PRIMARY KEY,
                token TEXT NOT NULL
            );
            INSERT INTO accounts VALUES
                (1, 'ceo@acme.io', 'FR', '2025-01-01'),
                (2, 'ops@beta.io', 'US', '2025-01-05');
            INSERT INTO invoices VALUES
                (10, 1, 'paid', 1200.0, '2025-01-10'),
                (11, 2, 'open', 450.0, '2025-02-12');
            INSERT INTO secrets VALUES (1, 'top-secret');
            "#,
        )
        .expect("seed");

    let catalog = Catalog::in_memory().expect("catalog");
    let db = catalog
        .register_sqlite_database("Test DB", ":memory:")
        .expect("reg db");
    let meta = catalog
        .sync_sqlite_connection(db.id, analytics.connection())
        .expect("sync");
    assert_eq!(meta.tables.len(), 3);

    let accounts = meta
        .tables
        .iter()
        .find(|t| t.name == "accounts")
        .expect("accounts");
    let invoices = meta
        .tables
        .iter()
        .find(|t| t.name == "invoices")
        .expect("invoices");
    let acc_id_field = accounts.fields.iter().find(|f| f.name == "id").expect("id");
    assert_eq!(acc_id_field.semantic_type.as_deref(), Some("type/PK"));
    assert_eq!(
        accounts
            .fields
            .iter()
            .find(|f| f.name == "email")
            .and_then(|f| f.semantic_type.as_deref()),
        Some("type/Email")
    );
    assert_eq!(
        accounts
            .fields
            .iter()
            .find(|f| f.name == "created_at")
            .and_then(|f| f.semantic_type.as_deref()),
        Some("type/CreationTimestamp")
    );
    let inv_fk = invoices
        .fields
        .iter()
        .find(|f| f.name == "account_id")
        .expect("fk");
    assert_eq!(inv_fk.semantic_type.as_deref(), Some("type/FK"));
    assert_eq!(inv_fk.fk_target_field_id, Some(acc_id_field.id));
    assert_eq!(
        invoices
            .fields
            .iter()
            .find(|f| f.name == "amount")
            .and_then(|f| f.semantic_type.as_deref()),
        Some("type/Currency")
    );
    assert_eq!(
        invoices
            .fields
            .iter()
            .find(|f| f.name == "status")
            .and_then(|f| f.semantic_type.as_deref()),
        Some("type/Category")
    );

    // Numeric MBQL ID resolution
    let (t_map, f_map) = catalog.id_maps_for_database(db.id).expect("maps");
    let raw_id_mbql = json!({
        "type": "query",
        "query": {
            "source-table": invoices.id,
            "fields": [["field", inv_fk.id]]
        }
    });
    let resolved_mbql = resolve_mbql_ids(&raw_id_mbql, &t_map, &f_map);
    assert_eq!(resolved_mbql["query"]["source-table"], "invoices");
    assert_eq!(resolved_mbql["query"]["fields"][0][1], "account_id");

    // Auth & Sessions
    let admin = catalog
        .ensure_admin_user("admin@test.io", "admin-secret")
        .expect("admin");
    let sess = catalog
        .authenticate("admin@test.io", "admin-secret", 3600)
        .expect("login");
    let fetched = catalog.get_user_by_session(&sess.id).expect("session user");
    assert_eq!(fetched.id, admin.id);
    assert!(matches!(
        catalog.authenticate("admin@test.io", "wrong", 3600),
        Err(QueryError::Unauthorized(_))
    ));

    // RBAC groups & enforcement
    let finance = catalog.create_group("Finance").expect("group");
    let analyst = catalog
        .create_user("ana@test.io", "Ana", "Finance", "pass123", false)
        .expect("analyst");
    catalog
        .add_user_to_group(analyst.id, finance.id)
        .expect("member");
    let analyst = catalog.get_user(analyst.id).expect("refresh analyst");

    // Default deny before grants
    let inv_q = json!({"type": "query", "query": {"source-table": "invoices"}});
    assert!(matches!(
        catalog.authorize_and_resolve_query(&analyst, db.id, &inv_q),
        Err(QueryError::Forbidden(_))
    ));

    // Grant wildcard read, explicitly deny `secrets`
    catalog
        .set_table_permission(finance.id, db.id, "*", PermissionLevel::Read)
        .expect("wild");
    catalog
        .set_table_permission(finance.id, db.id, "secrets", PermissionLevel::Deny)
        .expect("deny secrets");
    catalog
        .set_native_permission(finance.id, db.id, PermissionLevel::Read)
        .expect("native read");

    assert!(catalog
        .authorize_and_resolve_query(&analyst, db.id, &inv_q)
        .is_ok());
    assert!(matches!(
        catalog.authorize_and_resolve_query(
            &analyst,
            db.id,
            &json!({"type": "query", "query": {"source-table": "secrets"}})
        ),
        Err(QueryError::Forbidden(_))
    ));
    assert!(matches!(
        catalog.authorize_and_resolve_query(
            &analyst,
            db.id,
            &json!({"type": "native", "native": {"query": "SELECT * FROM secrets"}})
        ),
        Err(QueryError::Forbidden(_))
    ));
    assert!(matches!(
        catalog.authorize_and_resolve_query(
            &analyst,
            db.id,
            &json!({"type": "native", "native": {"query": "DROP TABLE invoices"}})
        ),
        Err(QueryError::Forbidden(_))
    ));

    // Collections, Cards, Dashboards & parameter mappings
    let col = catalog
        .create_collection("Finance KPIs", Some("Board metrics"), None, None)
        .expect("col");
    let card = catalog
        .create_card(
            &CreateCardInput {
                name: "Invoices Total".into(),
                description: None,
                collection_id: Some(col.id),
                database_id: Some(db.id),
                dataset_query: json!({
                    "database": db.id,
                    "type": "query",
                    "query": {
                        "source-table": "invoices",
                        "aggregation": [["sum", ["field", "amount"]]]
                    }
                }),
                display: "scalar".into(),
                visualization_settings: json!({}),
                is_model: false,
            },
            Some(admin.id),
        )
        .expect("card");
    let dash = catalog
        .create_dashboard(
            &CreateDashboardInput {
                name: "CFO Dashboard".into(),
                description: None,
                collection_id: Some(col.id),
                parameters: vec![json!({"id": "p_status", "name": "Status", "type": "category"})],
            },
            Some(admin.id),
        )
        .expect("dash");
    let dc = catalog
        .add_card_to_dashboard(
            dash.id,
            &AddDashcardInput {
                card_id: card.id,
                row: 0,
                col: 0,
                size_x: 6,
                size_y: 4,
                parameter_mappings: vec![ParameterMapping {
                    parameter_id: "p_status".into(),
                    card_id: Some(card.id),
                    target: json!(["dimension", ["field", "status"]]),
                }],
                visualization_settings: json!({}),
            },
        )
        .expect("dashcard");

    let parameterized_q = apply_parameters_to_dataset_query(
        &card.dataset_query,
        &dc.parameter_mappings,
        &[json!({"id": "p_status", "value": "paid"})],
    )
    .expect("apply params");
    let res = analytics
        .execute_dataset_request(&parameterized_q)
        .expect("exec");
    assert_eq!(res.data.rows, vec![vec![json!(1200.0)]]);
}

#[test]
fn xlsx_export_deterministic_zip_and_escaping() {
    let engine = seed_sales_db();
    let resp = engine
        .execute_mbql(&json!({
            "query": {
                "source-table": "users",
                "fields": [["field", "id"], ["field", "name"], ["field", "country"]],
                "order-by": [["asc", ["field", "id"]]]
            }
        }))
        .expect("exec");

    let bytes1 = dataset_to_xlsx(&resp).expect("xlsx1");
    let bytes2 = dataset_to_xlsx(&resp).expect("xlsx2");
    assert_eq!(bytes1, bytes2, "XLSX export must be deterministic");
    assert!(bytes1.starts_with(b"PK\x03\x04"));
    let text = String::from_utf8_lossy(&bytes1);
    assert!(text.contains("[Content_Types].xml"));
    assert!(text.contains("xl/workbook.xml"));
    assert!(text.contains("xl/worksheets/sheet1.xml"));
    assert!(text.contains("Bob &quot;Builder&quot;"));
    assert!(text.contains("<v>1</v>"));

    assert_eq!(excel_col_letter(0), "A");
    assert_eq!(excel_col_letter(25), "Z");
    assert_eq!(excel_col_letter(26), "AA");
    assert_eq!(excel_col_letter(27), "AB");
    assert_eq!(excel_col_letter(701), "ZZ");
}

#[test]
fn query_cache_lru_eviction_and_ttl() {
    let engine = seed_sales_db();
    let r1 = engine
        .execute_mbql(&json!({"query": {"source-table": "users", "limit": 1}}))
        .expect("r1");
    let r2 = engine
        .execute_mbql(&json!({"query": {"source-table": "orders", "limit": 1}}))
        .expect("r2");

    let mut cache = QueryCache::new(2, Duration::from_secs(60));
    assert!(cache.get("k1").is_none());
    cache.put("k1".into(), r1.clone());
    cache.put("k2".into(), r2.clone());
    assert!(cache.get("k1").is_some()); // k1 is now MRU, k2 is LRU
    cache.put("k3".into(), r1.clone()); // evicts k2
    assert!(cache.get("k2").is_none());
    assert!(cache.get("k1").is_some());
    assert!(cache.get("k3").is_some());
    let stats = cache.stats();
    assert_eq!(stats.evictions, 1);
    assert!(stats.hits >= 3);

    // Zero TTL expires immediately
    let mut short = QueryCache::new(4, Duration::from_nanos(1));
    short.put("exp".into(), r1);
    std::thread::sleep(Duration::from_millis(2));
    assert!(short.get("exp").is_none());
}

#[test]
fn password_hashing_salted_and_verified() {
    let h1 = hash_password("hunter2!").expect("h1");
    let h2 = hash_password("hunter2!").expect("h2");
    assert_ne!(h1, h2, "each password hash must use a unique random salt");
    assert!(h1.starts_with("pbkdf2_sha256$"));
    assert!(verify_password("hunter2!", &h1));
    assert!(verify_password("hunter2!", &h2));
    assert!(!verify_password("wrong", &h1));
    assert!(!verify_password("hunter2!", "corrupted$format"));
}

#[test]
fn native_sql_analyzer_extracts_tables_ignores_ctes_and_detects_ddl() {
    let a1 = analyze_native_sql(
        "WITH monthly AS (SELECT * FROM orders) SELECT * FROM monthly JOIN users u ON monthly.user_id = u.id",
    );
    assert!(!a1.is_write_or_ddl);
    assert!(!a1.has_multiple_statements);
    assert_eq!(
        a1.tables.into_iter().collect::<Vec<_>>(),
        vec!["orders", "users"]
    );

    let a2 = analyze_native_sql("SELECT 'DROP TABLE x' FROM orders; DELETE FROM orders");
    assert!(a2.is_write_or_ddl);
    assert!(a2.has_multiple_statements);
}

proptest! {
    #[test]
    fn prop_native_template_never_panics(template in ".*", v1 in ".*", v2 in ".*") {
        let mut vars = BTreeMap::new();
        vars.insert("a".to_string(), Value::String(v1));
        vars.insert("b".to_string(), Value::String(v2));
        let _ = compile_native_sql(&template, &vars, &BTreeMap::new(), Dialect::Postgres);
        let _ = compile_native_sql(&template, &vars, &BTreeMap::new(), Dialect::Sqlite);
        let _ = compile_native_sql(&template, &vars, &BTreeMap::new(), Dialect::Mysql);
    }

    #[test]
    fn prop_mbql_filter_sqli_always_parameterized(
        payload in ".*['\";\\-\\-].*|.{1,64}"
    ) {
        let sentinel = format!("SQLI_SENTINEL_{payload}");
        let mbql = json!({
            "query": {
                "source-table": "orders",
                "filter": ["=", ["field", "status"], sentinel.clone()]
            }
        });
        for dialect in [Dialect::Postgres, Dialect::Sqlite, Dialect::Mysql] {
            let compiled = compile_mbql(&mbql, dialect).expect("valid mbql");
            prop_assert!(!compiled.sql.contains("SQLI_SENTINEL_"));
            prop_assert_eq!(compiled.params, vec![SqlValue::Text(sentinel.clone())]);
        }
    }

    #[test]
    fn prop_native_sqli_always_parameterized(payload in ".{1,64}") {
        let sentinel = format!("NATIVE_SENTINEL_{payload}");
        let mut vars = BTreeMap::new();
        vars.insert("q".to_string(), Value::String(sentinel.clone()));
        for dialect in [Dialect::Postgres, Dialect::Sqlite, Dialect::Mysql] {
            let compiled = compile_native_sql(
                "SELECT * FROM orders WHERE note = {{q}}",
                &vars,
                &BTreeMap::new(),
                dialect,
            ).expect("native compile");
            prop_assert!(!compiled.sql.contains("NATIVE_SENTINEL_"));
            prop_assert_eq!(compiled.params, vec![SqlValue::Text(sentinel.clone())]);
        }
    }

    #[test]
    fn prop_native_multi_var_optional_clause_drops_when_any_missing(
        present_a in any::<bool>(),
        present_b in any::<bool>(),
        val_a in "[a-zA-Z0-9_]{1,12}",
        val_b in "[a-zA-Z0-9_]{1,12}"
    ) {
        let mut vars = BTreeMap::new();
        if present_a {
            vars.insert("a".to_string(), Value::String(val_a.clone()));
        }
        if present_b {
            vars.insert("b".to_string(), Value::String(val_b.clone()));
        }
        let tpl = "SELECT 1 FROM t WHERE 1=1 [[AND a = {{a}} AND b = {{b}}]]";
        let compiled = compile_native_sql(tpl, &vars, &BTreeMap::new(), Dialect::Postgres)
            .expect("compile");
        if present_a && present_b {
            prop_assert_eq!(compiled.sql, "SELECT 1 FROM t WHERE 1=1 AND a = $1 AND b = $2");
            prop_assert_eq!(compiled.params.len(), 2);
        } else {
            prop_assert_eq!(compiled.sql, "SELECT 1 FROM t WHERE 1=1");
            prop_assert!(compiled.params.is_empty());
        }
    }

    #[test]
    fn prop_arbitrary_mbql_json_never_panics(raw in ".*") {
        if let Ok(val) = serde_json::from_str::<Value>(&raw) {
            let _ = compile_mbql(&val, Dialect::Postgres);
            let _ = compile_mbql(&val, Dialect::Sqlite);
            let _ = compile_mbql(&val, Dialect::Mysql);
        }
    }

    #[test]
    fn prop_native_sql_analyzer_never_panics(sql in ".*") {
        let _ = analyze_native_sql(&sql);
    }

    #[test]
    fn prop_excel_col_letter_is_non_empty_ascii_upper(idx in 0usize..10_000) {
        let label = excel_col_letter(idx);
        prop_assert!(!label.is_empty());
        prop_assert!(label.bytes().all(|b| b.is_ascii_uppercase()));
    }

    #[test]
    fn prop_xlsx_xml_escaping_never_produces_unterminated_tags(s in ".*") {
        let engine = SqliteEngine::in_memory().expect("mem");
        let resp = engine
            .execute_native(
                "SELECT {{val}} AS text_col",
                &BTreeMap::from([("val".to_string(), Value::String(s))]),
                &BTreeMap::new(),
            )
            .expect("exec");
        let xlsx = dataset_to_xlsx(&resp).expect("xlsx");
        prop_assert!(xlsx.starts_with(b"PK\x03\x04"));
        prop_assert!(xlsx.len() > 200);
    }

    #[test]
    fn prop_pg_numeric_codec_roundtrips_integers(n in -1_000_000_000i64..=1_000_000_000i64) {
        let enc = encode_pg_numeric(&n.to_string()).expect("encode");
        let dec = decode_pg_numeric(&enc).expect("decode");
        prop_assert_eq!(dec, json!(n));
    }

    #[test]
    fn prop_pg_numeric_codec_never_panics_on_garbage(raw in prop::collection::vec(any::<u8>(), 0..64)) {
        let _ = decode_pg_numeric(&raw);
    }

    #[test]
    fn prop_pg_date_codec_roundtrips_range(days in -20_000i32..=20_000i32) {
        let iso = decode_pg_date(days);
        let back = encode_pg_date(&iso).expect("roundtrip");
        prop_assert_eq!(back, days);
    }

    #[test]
    fn prop_pg_timestamp_codec_roundtrips_seconds(secs in -1_000_000_000i64..=1_000_000_000i64) {
        let micros = secs * 1_000_000;
        let iso = decode_pg_timestamp_micros(micros);
        let back = encode_pg_timestamp_micros(&iso).expect("roundtrip");
        prop_assert_eq!(back, micros);
    }

    #[test]
    fn prop_pg_uri_parser_never_panics(uri in ".*") {
        let _ = PostgresConfig::from_uri(&uri);
    }

    #[test]
    fn prop_sandbox_native_sql_never_interpolates_attribute(attr in "['\";a-zA-Z0-9_ -]{1,40}") {
        let base = compile_native_sql(
            "SELECT id, tenant_id FROM orders WHERE status = {{s}}",
            &BTreeMap::from([("s".into(), json!("paid"))]),
            &BTreeMap::new(),
            Dialect::Postgres,
        ).expect("base");
        let sentinel = format!("TENANT_SENTINEL_{attr}");
        let sb = vec![ActiveSandbox {
            table_name: "orders".into(),
            column_name: "tenant_id".into(),
            attribute_value: SqlValue::Text(sentinel.clone()),
            allowed_fields: None,
        }];
        let wrapped = wrap_native_sql_with_sandboxes(&base, &sb);
        prop_assert!(!wrapped.sql.contains("TENANT_SENTINEL_"));
        prop_assert!(wrapped.sql.contains("WHERE \"tenant_id\" = $2"));
        prop_assert_eq!(wrapped.params.last(), Some(&SqlValue::Text(sentinel)));
    }
}

#[test]
fn postgres_config_uri_details_and_type_mappings() {
    let cfg =
        PostgresConfig::from_uri("postgres://bi_user:p@ss@127.0.0.1:5439/prod_bi?sslmode=disable")
            .expect("parse uri");
    assert_eq!(cfg.host, "127.0.0.1");
    assert_eq!(cfg.port, 5439);
    assert_eq!(cfg.dbname, "prod_bi");
    assert_eq!(cfg.user, "bi_user");
    assert_eq!(cfg.password, "p@ss");
    assert_eq!(cfg.sslmode.as_deref(), Some("disable"));

    let rt = PostgresConfig::from_details(&cfg.to_details_json()).expect("from details");
    assert_eq!(rt, cfg);

    assert_eq!(pg_type_name_to_base_type("int4"), "type/Integer");
    assert_eq!(pg_type_name_to_base_type("numeric"), "type/Decimal");
    assert_eq!(pg_type_name_to_base_type("uuid"), "type/UUID");
    assert_eq!(pg_type_name_to_base_type("bool"), "type/Boolean");
    assert_eq!(pg_type_name_to_base_type("timestamptz"), "type/DateTime");
    assert_eq!(pg_type_name_to_base_type("text"), "type/Text");

    let uuid = "550e8400-e29b-41d4-a716-446655440000";
    let raw = encode_pg_uuid(uuid).expect("encode uuid");
    assert_eq!(decode_pg_uuid(&raw).expect("decode uuid"), uuid);
}

#[test]
fn sandboxing_mbql_joins_and_field_level_enforcement() {
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "orders",
            "joins": [{
                "strategy": "inner-join",
                "source-table": "customers",
                "alias": "c",
                "condition": ["=", ["field", "customer_id"], ["field", "id", {"join-alias": "c"}]]
            }],
            "fields": [["field", "id"], ["field", "name", {"join-alias": "c"}]]
        }
    });
    let sb = vec![
        ActiveSandbox {
            table_name: "orders".into(),
            column_name: "tenant_id".into(),
            attribute_value: SqlValue::Text("acme".into()),
            allowed_fields: Some(vec!["id".into(), "customer_id".into(), "tenant_id".into()]),
        },
        ActiveSandbox {
            table_name: "customers".into(),
            column_name: "tenant_id".into(),
            attribute_value: SqlValue::Text("acme".into()),
            allowed_fields: Some(vec!["id".into(), "name".into(), "tenant_id".into()]),
        },
    ];
    let injected = apply_mbql_sandboxes(&mbql, &sb).expect("sandbox");
    let compiled = compile_mbql(&injected, Dialect::Postgres).expect("compile");
    assert!(compiled.sql.contains("\"orders\".\"tenant_id\" = $1"));
    assert!(compiled.sql.contains("\"c\".\"tenant_id\" = $2"));
    assert_eq!(
        compiled.params,
        vec![SqlValue::Text("acme".into()), SqlValue::Text("acme".into())]
    );

    // Accessing hidden field on joined table fails closed
    let bad_mbql = json!({
        "type": "query",
        "query": {
            "source-table": "orders",
            "joins": [{
                "strategy": "inner-join",
                "source-table": "customers",
                "alias": "c",
                "condition": ["=", ["field", "customer_id"], ["field", "id", {"join-alias": "c"}]]
            }],
            "fields": [["field", "id"], ["field", "ssn", {"join-alias": "c"}]]
        }
    });
    assert!(matches!(
        apply_mbql_sandboxes(&bad_mbql, &sb),
        Err(QueryError::Forbidden(_))
    ));
}

#[test]
fn alert_evaluator_delivers_live_http_webhook_and_recording_sink() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let engine = SqliteEngine::in_memory().expect("mem");
    engine
        .execute_batch(
            "CREATE TABLE alerts_t (id INTEGER, v REAL); INSERT INTO alerts_t VALUES (1, 250.0);",
        )
        .expect("seed");
    let resp = engine
        .execute_mbql(&json!({"query": {"source-table": "alerts_t", "aggregation": [["sum", ["field", "v"]]]}}))
        .expect("exec");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let handle = std::thread::spawn(move || {
        use std::io::BufRead;
        let (mut stream, _) = listener.accept().expect("accept");
        let mut reader = std::io::BufReader::new(stream.try_clone().expect("clone"));
        let mut req = String::new();
        let mut content_len = 0usize;
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).expect("read header");
            if n == 0 || line == "\r\n" || line == "\n" {
                req.push_str(&line);
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
            req.push_str(&line);
        }
        let mut body = vec![0u8; content_len];
        if content_len > 0 {
            reader.read_exact(&mut body).expect("read body");
            req.push_str(&String::from_utf8_lossy(&body));
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .expect("write");
        req
    });

    let catalog = Catalog::in_memory().expect("cat");
    let db = catalog
        .register_sqlite_database("Test", ":memory:")
        .expect("db");
    let card = catalog
        .create_card(
            &CreateCardInput {
                name: "Revenue Spike".into(),
                description: None,
                collection_id: None,
                database_id: Some(db.id),
                dataset_query: json!({"type": "query", "query": {"source-table": "alerts_t"}}),
                display: "scalar".into(),
                visualization_settings: json!({}),
                is_model: false,
            },
            None,
        )
        .expect("card");
    let alert = catalog
        .create_alert(
            &CreateAlertInput {
                name: "Webhook Alert".into(),
                card_id: card.id,
                condition: AlertConditionType::Goal,
                goal_value: Some(200.0),
                goal_comparison: GoalComparison::Above,
                channel_type: AlertChannelType::Webhook,
                channel_target: format!("http://127.0.0.1:{port}/hook"),
                enabled: true,
                cron_schedule: None,
                attachment_format: None,
                ..Default::default()
            },
            None,
        )
        .expect("alert");

    let http_sink = HttpWebhookSink::default();
    let eval = evaluate_alert(&alert, &card.name, &resp, &http_sink).expect("eval");
    assert!(eval.triggered && eval.delivered);
    let received = handle.join().expect("join");
    assert!(received.starts_with("POST /hook HTTP/1.1"));
    assert!(received.contains("\"alert_name\":\"Webhook Alert\""));

    let rec = RecordingSink::new();
    let ev2 = evaluate_alert(&alert, &card.name, &resp, &rec).expect("rec eval");
    assert!(ev2.triggered);
    assert_eq!(rec.recorded().len(), 1);
}

#[test]
fn saved_model_cycle_detection_and_audit_log() {
    let catalog = Catalog::in_memory().expect("cat");
    let db = catalog
        .register_sqlite_database("M", ":memory:")
        .expect("db");
    let c1 = catalog
        .create_card(
            &CreateCardInput {
                name: "Cyclic".into(),
                description: None,
                collection_id: None,
                database_id: Some(db.id),
                dataset_query: json!({"type": "query", "query": {"source-table": "card__1"}}),
                display: "table".into(),
                visualization_settings: json!({}),
                is_model: true,
            },
            None,
        )
        .expect("card");
    let res = catalog.resolve_model_references(&json!({
        "type": "query",
        "query": {"source-table": format!("card__{}", c1.id)}
    }));
    assert!(matches!(res, Err(QueryError::InvalidMbql(_))));

    let _ = catalog
        .record_audit_event(
            None,
            "test_action",
            Some(db.id),
            None,
            None,
            &json!({"ok": true}),
            "ok",
            5,
        )
        .expect("audit");
    let logs = catalog.list_audit_logs(10).expect("list");
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].action, "test_action");
    let _ = TableSandboxPolicy {
        group_id: 1,
        database_id: db.id,
        table_name: "t".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: None,
    };
}

// =============================================================================
// Pass 4: Advanced MBQL Expressions/Windows, Transitive CTE Models, Drill-Through,
//         Formula-Injection Neutralization, Adversarial Security & Proptest Fuzzing
// =============================================================================

#[test]
fn mbql_advanced_expressions_regex_datetime_add_datediff_offset() {
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "orders",
            "expressions": {
                "domain": ["regex-match-first", ["field", "email"], "@([^.]+)"],
                "due_date": ["datetime-add", ["field", "created_at"], 30, "day"],
                "lead_days": ["datediff", ["field", "created_at"], ["field", "shipped_at"], "day"]
            },
            "fields": [
                ["expression", "domain"],
                ["expression", "due_date"],
                ["expression", "lead_days"]
            ]
        }
    });

    let pg = compile_mbql(&mbql, Dialect::Postgres).expect("pg");
    assert!(pg.sql.contains(r#"SUBSTRING("email" FROM $1) AS "domain""#));
    assert!(pg
        .sql
        .contains(r#"(CAST("created_at" AS TIMESTAMP) + INTERVAL '30 day') AS "due_date""#));
    assert!(pg
        .sql
        .contains(r#"(CAST("shipped_at" AS DATE) - CAST("created_at" AS DATE)) AS "lead_days""#));
    assert_eq!(pg.params, vec![SqlValue::Text("@([^.]+)".into())]);

    let sq = compile_mbql(&mbql, Dialect::Sqlite).expect("sqlite");
    assert!(sq.sql.contains(r#"REGEXP_SUBSTR("email", ?)"#));
    assert!(sq.sql.contains(r#"datetime("created_at", '+30 days')"#));

    let my = compile_mbql(&mbql, Dialect::Mysql).expect("mysql");
    assert!(my.sql.contains("REGEXP_SUBSTR(`email`, ?)"));
    assert!(my.sql.contains("DATE_ADD(`created_at`, INTERVAL 30 DAY)"));
    assert!(my
        .sql
        .contains("TIMESTAMPDIFF(DAY, `created_at`, `shipped_at`)"));

    // Window `offset` aggregation (LAG & LEAD) + live SQLite execution!
    let engine = seed_sales_db();
    let offset_q = json!({
        "type": "query",
        "query": {
            "source-table": "orders",
            "filter": ["=", ["field", "status"], "paid"],
            "breakout": [["field", "created_at", {"temporal-unit": "month"}]],
            "aggregation": [
                ["sum", ["field", "revenue"]],
                ["aggregation-options", ["offset", ["sum", ["field", "revenue"]], -1], {"display-name": "prev_rev"}],
                ["aggregation-options", ["offset", ["sum", ["field", "revenue"]], 1], {"display-name": "next_rev"}]
            ],
            "order-by": [["asc", ["field", "created_at", {"temporal-unit": "month"}]]]
        }
    });
    let pg_off = compile_mbql(&offset_q, Dialect::Postgres).expect("pg offset");
    assert!(pg_off.sql.contains(
        r#"LAG(SUM("revenue"), 1) OVER (ORDER BY DATE_TRUNC('month', "created_at")) AS "prev_rev""#
    ));
    assert!(pg_off.sql.contains(
        r#"LEAD(SUM("revenue"), 1) OVER (ORDER BY DATE_TRUNC('month', "created_at")) AS "next_rev""#
    ));

    let live = engine.execute_mbql(&offset_q).expect("live sqlite offset");
    assert_eq!(
        live.data.rows,
        vec![
            vec![json!("2025-01-01"), json!(200.0), Value::Null, json!(450.0)],
            vec![json!("2025-02-01"), json!(450.0), json!(200.0), json!(50.0)],
            vec![json!("2025-04-01"), json!(50.0), json!(450.0), Value::Null],
        ]
    );
}

#[test]
fn nested_saved_models_cte_compilation_and_transitive_sandboxing() {
    let engine = SqliteEngine::in_memory().expect("db");
    engine
        .execute_batch(
            r#"
            CREATE TABLE orders (
                id INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                status TEXT NOT NULL,
                revenue REAL NOT NULL,
                cost REAL NOT NULL
            );
            INSERT INTO orders VALUES
                (1, 'acme',   'paid',     400.0, 120.0),
                (2, 'acme',   'paid',     150.0,  50.0),
                (3, 'acme',   'refunded',  80.0,  20.0),
                (4, 'globex', 'paid',     900.0, 300.0),
                (5, 'globex', 'paid',     250.0,  70.0);
            "#,
        )
        .expect("seed");

    let catalog = Catalog::in_memory().expect("catalog");
    let db1 = catalog
        .register_sqlite_database("Primary", ":memory:")
        .expect("db1");
    let db2 = catalog
        .register_sqlite_database("Secondary", ":memory:")
        .expect("db2");
    let _ = catalog
        .sync_sqlite_connection(db1.id, engine.connection())
        .expect("sync");

    let admin = catalog
        .ensure_admin_user("admin@cte.local", "pw")
        .expect("admin");
    let grp_a = catalog.create_group("Group A").expect("grp a");
    let grp_b = catalog.create_group("Group B").expect("grp b");
    let alice = catalog
        .create_user("alice@cte.local", "Alice", "A", "pw", false)
        .expect("alice");
    let bob = catalog
        .create_user("bob@cte.local", "Bob", "B", "pw", false)
        .expect("bob");
    catalog.add_user_to_group(alice.id, grp_a.id).expect("m1");
    catalog.add_user_to_group(bob.id, grp_b.id).expect("m2");
    catalog
        .set_user_attribute(alice.id, "tenant_id", "acme")
        .expect("a1");
    catalog
        .set_user_attribute(bob.id, "tenant_id", "globex")
        .expect("a2");
    let alice = catalog.get_user(alice.id).expect("u1");
    let bob = catalog.get_user(bob.id).expect("u2");

    for gid in [grp_a.id, grp_b.id] {
        catalog
            .set_table_permission(gid, db1.id, "orders", PermissionLevel::Read)
            .expect("perm");
        catalog
            .set_table_sandbox(&TableSandboxPolicy {
                group_id: gid,
                database_id: db1.id,
                table_name: "orders".into(),
                column_name: "tenant_id".into(),
                attribute_key: "tenant_id".into(),
                allowed_fields: Some(vec![
                    "id".into(),
                    "tenant_id".into(),
                    "status".into(),
                    "revenue".into(),
                ]),
            })
            .expect("sb");
    }

    // Level-1 Model: paid orders (implicit SELECT * -> narrowed to allowed_fields for sandboxed users!)
    let m1 = catalog
        .create_card(
            &CreateCardInput {
                name: "L1 Paid Orders".into(),
                description: None,
                collection_id: None,
                database_id: Some(db1.id),
                dataset_query: json!({
                    "database": db1.id,
                    "type": "query",
                    "query": {
                        "source-table": "orders",
                        "filter": ["=", ["field", "status"], "paid"]
                    }
                }),
                display: "table".into(),
                visualization_settings: json!({}),
                is_model: true,
            },
            Some(admin.id),
        )
        .expect("m1");

    // Level-2 Nested Model referencing Level-1 (`card__<m1.id>`)
    let m2 = catalog
        .create_card(
            &CreateCardInput {
                name: "L2 High Value Paid Orders".into(),
                description: None,
                collection_id: None,
                database_id: Some(db1.id),
                dataset_query: json!({
                    "database": db1.id,
                    "type": "query",
                    "query": {
                        "source-table": format!("card__{}", m1.id),
                        "fields": [["field", "id"], ["field", "revenue"]],
                        "filter": [">=", ["field", "revenue"], 200.0]
                    }
                }),
                display: "table".into(),
                visualization_settings: json!({}),
                is_model: true,
            },
            Some(admin.id),
        )
        .expect("m2");

    // Outer query on Level-2 model -> must compile to WITH "card__1" AS (...), "card__2" AS (...)
    let outer_q = json!({
        "database": db1.id,
        "type": "query",
        "query": {
            "source-table": format!("card__{}", m2.id),
            "aggregation": [["count"], ["sum", ["field", "revenue"]]]
        }
    });

    let p_alice_pg = catalog
        .authorize_and_prepare_query(Some(&alice), db1.id, &outer_q, Dialect::Postgres)
        .expect("alice pg");
    assert!(p_alice_pg.compiled.sql.starts_with("WITH "));
    assert!(p_alice_pg
        .compiled
        .sql
        .contains(&format!(r#""card__{}" AS ("#, m1.id)));
    assert!(p_alice_pg
        .compiled
        .sql
        .contains(&format!(r#""card__{}" AS ("#, m2.id)));
    assert!(p_alice_pg.compiled.sql.contains(r#""tenant_id" = $2"#));
    assert!(!p_alice_pg.compiled.sql.contains(r#""cost""#));

    let p_alice = catalog
        .authorize_and_prepare_query(Some(&alice), db1.id, &outer_q, Dialect::Sqlite)
        .expect("alice sq");
    let p_bob = catalog
        .authorize_and_prepare_query(Some(&bob), db1.id, &outer_q, Dialect::Sqlite)
        .expect("bob sq");
    let p_admin = catalog
        .authorize_and_prepare_query(Some(&admin), db1.id, &outer_q, Dialect::Sqlite)
        .expect("admin sq");

    // Distinct cache keys across Group A, Group B, and Admin
    assert_ne!(p_alice.cache_key, p_bob.cache_key);
    assert_ne!(p_alice.cache_key, p_admin.cache_key);

    // Exact transitive row isolation on live SQLite
    let r_alice = engine.execute_compiled(&p_alice.compiled).expect("r_alice");
    let r_bob = engine.execute_compiled(&p_bob.compiled).expect("r_bob");
    let r_admin = engine.execute_compiled(&p_admin.compiled).expect("r_admin");
    assert_eq!(r_alice.data.rows, vec![vec![json!(1), json!(400.0)]]);
    assert_eq!(r_bob.data.rows, vec![vec![json!(2), json!(1150.0)]]);
    assert_eq!(r_admin.data.rows, vec![vec![json!(3), json!(1550.0)]]);

    // Sandbox bypass attempt #1: Admin-created model selecting restricted `cost` column -> FORBIDDEN for Alice!
    let leaky_model = catalog
        .create_card(
            &CreateCardInput {
                name: "Admin Margin Model".into(),
                description: None,
                collection_id: None,
                database_id: Some(db1.id),
                dataset_query: json!({
                    "database": db1.id,
                    "type": "query",
                    "query": {
                        "source-table": "orders",
                        "fields": [["field", "id"], ["field", "revenue"], ["field", "cost"]]
                    }
                }),
                display: "table".into(),
                visualization_settings: json!({}),
                is_model: true,
            },
            Some(admin.id),
        )
        .expect("leaky");
    let bypass1 = catalog.authorize_and_prepare_query(
        Some(&alice),
        db1.id,
        &json!({"database": db1.id, "type": "query", "query": {"source-table": format!("card__{}", leaky_model.id)}}),
        Dialect::Sqlite,
    );
    assert!(matches!(bypass1, Err(QueryError::Forbidden(_))));

    // Sandbox bypass attempt #2: Outer query asking for restricted `cost` on wildcard model `m1` -> FORBIDDEN!
    let bypass2 = catalog.authorize_and_prepare_query(
        Some(&alice),
        db1.id,
        &json!({"database": db1.id, "type": "query", "query": {"source-table": format!("card__{}", m1.id), "fields": [["field", "cost"]]}}),
        Dialect::Sqlite,
    );
    assert!(matches!(bypass2, Err(QueryError::Forbidden(_))));

    // Sandbox bypass attempt #3: Native SQL model MUST also inherit transitive row sandbox!
    let native_model = catalog
        .create_card(
            &CreateCardInput {
                name: "Native Paid Orders Model".into(),
                description: None,
                collection_id: None,
                database_id: Some(db1.id),
                dataset_query: json!({
                    "database": db1.id,
                    "type": "native",
                    "native": {
                        "query": "SELECT * FROM orders WHERE status = {{st}}",
                        "params": {"st": "paid"}
                    }
                }),
                display: "table".into(),
                visualization_settings: json!({}),
                is_model: true,
            },
            Some(admin.id),
        )
        .expect("native model");
    let p_nat_alice = catalog
        .authorize_and_prepare_query(
            Some(&alice),
            db1.id,
            &json!({"database": db1.id, "type": "query", "query": {"source-table": format!("card__{}", native_model.id), "aggregation": [["sum", ["field", "revenue"]]]}}),
            Dialect::Sqlite,
        )
        .expect("native model alice");
    let r_nat_alice = engine
        .execute_compiled(&p_nat_alice.compiled)
        .expect("exec native model");
    assert_eq!(r_nat_alice.data.rows, vec![vec![json!(550.0)]]);

    // Cross-DB model reference blocked
    let other_db_model = catalog
        .create_card(
            &CreateCardInput {
                name: "Other DB Model".into(),
                description: None,
                collection_id: None,
                database_id: Some(db2.id),
                dataset_query: json!({"database": db2.id, "type": "query", "query": {"source-table": "orders"}}),
                display: "table".into(),
                visualization_settings: json!({}),
                is_model: true,
            },
            Some(admin.id),
        )
        .expect("other db");
    let cross_db = catalog.authorize_and_prepare_query(
        Some(&alice),
        db1.id,
        &json!({"database": db1.id, "type": "query", "query": {"source-table": format!("card__{}", other_db_model.id)}}),
        Dialect::Sqlite,
    );
    assert!(matches!(cross_db, Err(QueryError::Forbidden(_))));
}

#[test]
fn interactive_drill_through_cell_zoom_and_underlying() {
    let engine = seed_sales_db();
    let base = json!({
        "type": "query",
        "query": {
            "source-table": "orders",
            "filter": ["=", ["field", "status"], "paid"],
            "breakout": [["field", "created_at", {"temporal-unit": "month"}]],
            "aggregation": [["sum", ["field", "revenue"]]],
            "order-by": [["asc", ["field", "created_at", {"temporal-unit": "month"}]]]
        }
    });

    // 1. Zoom into February 2025 -> range [2025-02-01, 2025-03-01) with daily breakout
    let zoomed = build_drill_through_query(
        &base,
        &DrillThroughAction::ZoomTimeBucket {
            field: "created_at".into(),
            bucket_start: "2025-02-01".into(),
            from_unit: TemporalUnit::Month,
            to_unit: None,
        },
    )
    .expect("zoom");
    let r_zoom = engine.execute_mbql(&zoomed).expect("exec zoom");
    assert_eq!(
        r_zoom.data.rows,
        vec![
            vec![json!("2025-02-10"), json!(300.0)],
            vec![json!("2025-02-20"), json!(150.0)],
        ]
    );

    // Leap-year February 2024 zooms cleanly to 2024-03-01
    let leap_zoom = build_drill_through_query(
        &base,
        &DrillThroughAction::ZoomTimeBucket {
            field: "created_at".into(),
            bucket_start: "2024-02-29".into(),
            from_unit: TemporalUnit::Day,
            to_unit: Some(TemporalUnit::Hour),
        },
    )
    .expect("leap zoom");
    let leap_pg = compile_mbql(&leap_zoom, Dialect::Postgres).expect("leap pg");
    assert_eq!(
        leap_pg.params,
        vec![
            SqlValue::Text("paid".into()),
            SqlValue::Text("2024-02-29".into()),
            SqlValue::Text("2024-03-01".into()),
        ]
    );

    // 2. Cell filter by clicked value
    let cell_filtered = build_drill_through_query(
        &base,
        &DrillThroughAction::CellFilter {
            field: "user_id".into(),
            value: json!(1),
            operator: None,
        },
    )
    .expect("cell filter");
    let r_cell = engine.execute_mbql(&cell_filtered).expect("exec cell");
    assert_eq!(
        r_cell.data.rows,
        vec![
            vec![json!("2025-01-01"), json!(200.0)],
            vec![json!("2025-02-01"), json!(300.0)],
        ]
    );

    // 3. View underlying raw rows (strips aggregation & breakout, keeps filters)
    let underlying = build_drill_through_query(
        &zoomed,
        &DrillThroughAction::ViewUnderlying {
            filters: vec![json!(["=", ["field", "user_id"], 1])],
            limit: Some(10),
        },
    )
    .expect("underlying");
    let r_raw = engine.execute_mbql(&underlying).expect("exec raw");
    assert_eq!(r_raw.row_count, 1);
    assert_eq!(r_raw.data.rows[0][0], json!(102));

    // Rejects invalid drill operator
    assert!(matches!(
        build_drill_through_query(
            &base,
            &DrillThroughAction::CellFilter {
                field: "status".into(),
                value: json!("paid"),
                operator: Some("OR 1=1".into()),
            }
        ),
        Err(QueryError::InvalidMbql(_))
    ));
}

#[test]
fn native_field_filters_and_sqli_torture() {
    let tpl =
        "SELECT id, status FROM orders WHERE {{status_ff}} [[AND {{note_ff}}]] ORDER BY id ASC";
    let mut tags = BTreeMap::new();
    tags.insert(
        "status_ff".into(),
        TemplateTag {
            name: "status_ff".into(),
            param_type: Some(NativeParamType::Dimension),
            required: None,
            default: None,
            dimension: Some(json!(["field", "status"])),
            table: Some("orders".into()),
        },
    );
    tags.insert(
        "note_ff".into(),
        TemplateTag {
            name: "note_ff".into(),
            param_type: Some(NativeParamType::Dimension),
            required: None,
            default: None,
            dimension: Some(json!(["field", "note"])),
            table: None,
        },
    );

    // Unbound Field Filter outside [[...]] -> `1 = 1`; inside [[...]] -> dropped
    let c_empty = compile_native_sql(tpl, &BTreeMap::new(), &tags, Dialect::Postgres)
        .expect("unbound field filter");
    assert_eq!(
        c_empty.sql,
        "SELECT id, status FROM orders WHERE 1 = 1 ORDER BY id ASC"
    );
    assert!(c_empty.params.is_empty());

    // Bound with array + adversarial SQLi contains filter
    let mut vars = BTreeMap::new();
    vars.insert(
        "status_ff".into(),
        json!(["paid", "'; DROP TABLE orders; --"]),
    );
    vars.insert(
        "note_ff".into(),
        json!({"operator": "contains", "value": "vip' OR '1'='1", "case-sensitive": false}),
    );
    let c_bound = compile_native_sql(tpl, &vars, &tags, Dialect::Postgres).expect("bound ff");
    assert_eq!(
        c_bound.sql,
        r#"SELECT id, status FROM orders WHERE "orders"."status" IN ($1, $2) AND "note" ILIKE $3 ORDER BY id ASC"#
    );
    assert!(!c_bound.sql.contains("DROP TABLE"));
    assert_eq!(c_bound.params.len(), 3);

    // NUL byte in MBQL table/field/alias rejected
    assert!(matches!(
        compile_mbql(
            &json!({"query": {"source-table": "orders\0evil"}}),
            Dialect::Postgres
        ),
        Err(QueryError::InvalidMbql(_))
    ));
    assert!(matches!(
        compile_mbql(
            &json!({"query": {"source-table": "orders", "fields": [["field", "id\0drop"]]}}),
            Dialect::Postgres
        ),
        Err(QueryError::InvalidMbql(_))
    ));
    // Unknown join-alias even when query has NO joins rejected
    assert!(matches!(
        compile_mbql(
            &json!({"query": {"source-table": "orders", "fields": [["field", "id", {"join-alias": "ghost"}]]}}),
            Dialect::Postgres
        ),
        Err(QueryError::InvalidMbql(_))
    ));
    // Invalid as-of date in time-interval rejected
    assert!(matches!(
        compile_mbql(
            &json!({"query": {"source-table": "orders", "filter": ["time-interval", ["field", "created_at"], -7, "day", {"as-of": "2025-01-01'; DROP TABLE orders;--"}]}}),
            Dialect::Postgres
        ),
        Err(QueryError::InvalidMbql(_))
    ));

    // Native SQL analyzer catches quoted-alias comma joins and PostgreSQL COPY / DO / SET
    let a1 = analyze_native_sql(r#"SELECT * FROM "orders" "o", "secret_payroll""#);
    assert!(a1.tables.contains("orders"));
    assert!(a1.tables.contains("secret_payroll"));
    assert!(analyze_native_sql("COPY orders TO PROGRAM 'id'").is_write_or_ddl);
    assert!(analyze_native_sql("DO $$ BEGIN DROP TABLE orders; END $$").is_write_or_ddl);
    assert!(analyze_native_sql("SET ROLE superuser").is_write_or_ddl);
}

#[test]
fn csv_and_xlsx_formula_injection_neutralization() {
    let ds = DatasetResponse {
        data: DatasetData {
            cols: vec![
                DatasetColumn {
                    name: "id".into(),
                    display_name: "id".into(),
                    base_type: "type/Integer".into(),
                    effective_type: "type/Integer".into(),
                    source: "native".into(),
                },
                DatasetColumn {
                    name: "=EVIL_HDR()".into(),
                    display_name: "=EVIL_HDR()".into(),
                    base_type: "type/Text".into(),
                    effective_type: "type/Text".into(),
                    source: "native".into(),
                },
                DatasetColumn {
                    name: "delta".into(),
                    display_name: "delta".into(),
                    base_type: "type/Float".into(),
                    effective_type: "type/Float".into(),
                    source: "native".into(),
                },
            ],
            rows: vec![
                vec![json!(1), json!("=CMD|' /C calc'!A0"), json!(-42.5)],
                vec![json!(2), json!("+1+1"), json!(10.0)],
                vec![json!(3), json!("-2+3"), json!(0.0)],
                vec![json!(4), json!("@SUM(A1:A5)"), json!(5.0)],
                vec![json!(5), json!("\t=HYPERLINK(\"http://evil\")"), json!(1.0)],
                vec![json!(6), json!("\r=1+1"), json!(2.0)],
                vec![json!(7), json!("normal safe text"), json!(3.0)],
            ],
            native_form: NativeForm {
                query: "SELECT 1".into(),
                params: Vec::new(),
            },
        },
        row_count: 7,
        status: "completed".into(),
        running_time: 0,
    };

    let csv = dataset_to_csv(&ds).expect("safe csv");
    assert!(csv.starts_with("id,'=EVIL_HDR(),delta\n"));
    assert!(csv.contains("1,'=CMD|' /C calc'!A0,-42.5\n"));
    assert!(csv.contains("2,'+1+1,10.0\n") || csv.contains("2,'+1+1,10\n"));
    assert!(csv.contains("3,'-2+3,"));
    assert!(csv.contains("4,'@SUM(A1:A5),"));
    assert!(csv.contains("5,\"'\t=HYPERLINK"));
    assert!(csv.contains("6,\"'\r=1+1"));
    assert!(csv.contains("7,normal safe text,"));

    // Opt-out mode preserves raw values when explicitly disabled
    let raw_csv = dataset_to_csv_with_options(
        &ds,
        ExportOptions {
            neutralize_formulas: false,
        },
    )
    .expect("raw csv");
    assert!(raw_csv.starts_with("id,=EVIL_HDR(),delta\n"));
    assert!(raw_csv.contains("1,=CMD|' /C calc'!A0,-42.5\n"));

    // XLSX neutralizes formula strings and headers while keeping numeric cells as `<v>-42.5</v>`
    let xlsx = dataset_to_xlsx(&ds).expect("safe xlsx");
    assert!(xlsx.starts_with(b"PK\x03\x04"));
    let xlsx_txt = String::from_utf8_lossy(&xlsx);
    assert!(xlsx_txt.contains("&apos;=EVIL_HDR()"));
    assert!(xlsx_txt.contains("&apos;=CMD|"));
    assert!(xlsx_txt.contains("&apos;+1+1"));
    assert!(xlsx_txt.contains("&apos;-2+3"));
    assert!(xlsx_txt.contains("&apos;@SUM(A1:A5)"));
    assert!(xlsx_txt.contains("<v>-42.5</v>"));
    assert!(xlsx_txt.contains("normal safe text"));

    let raw_xlsx = dataset_to_xlsx_with_options(
        &ds,
        ExportOptions {
            neutralize_formulas: false,
        },
    )
    .expect("raw xlsx");
    let raw_xlsx_txt = String::from_utf8_lossy(&raw_xlsx);
    assert!(raw_xlsx_txt.contains("<t>=EVIL_HDR()</t>"));
}

#[test]
fn auth_constant_time_session_expiry_revocation_and_private_collections() {
    let catalog = Catalog::in_memory().expect("catalog");
    let alice = catalog
        .create_user("alice@sec.local", "Alice", "A", "StrongPass1!", false)
        .expect("alice");
    let bob = catalog
        .create_user("bob@sec.local", "Bob", "B", "StrongPass2!", false)
        .expect("bob");

    // Constant-time session hash verification
    let sess = catalog
        .authenticate("alice@sec.local", "StrongPass1!", 3600)
        .expect("login");
    let digest = hash_session_token(&sess.id);
    assert_ne!(digest, sess.id);
    assert!(verify_session_token_hash(&sess.id, &digest));
    assert!(!verify_session_token_hash("tampered-token", &digest));
    assert!(constant_time_eq(digest.as_bytes(), digest.as_bytes()));

    // Immediate expiry via exact TTL = 0
    let expired_sess = catalog
        .authenticate_with_exact_ttl("alice@sec.local", "StrongPass1!", 0)
        .expect("zero ttl");
    assert!(matches!(
        catalog.get_user_by_session(&expired_sess.id),
        Err(QueryError::Unauthorized(_))
    ));

    // Revoking all sessions invalidates active token immediately
    assert_eq!(catalog.revoke_all_user_sessions(alice.id).expect("rev"), 1);
    assert!(matches!(
        catalog.get_user_by_session(&sess.id),
        Err(QueryError::Unauthorized(_))
    ));

    // Deactivating user blocks future logins
    catalog.set_user_active(bob.id, false).expect("disable");
    assert!(matches!(
        catalog.authenticate("bob@sec.local", "StrongPass2!", 3600),
        Err(QueryError::Unauthorized(_))
    ));
    catalog.set_user_active(bob.id, true).expect("reenable");

    // Private collections: personal collection + group-restricted collection
    let grp_a = catalog.create_group("Team A").expect("ga");
    let grp_b = catalog.create_group("Team B").expect("gb");
    catalog.add_user_to_group(alice.id, grp_a.id).expect("ma");
    catalog.add_user_to_group(bob.id, grp_b.id).expect("mb");
    let alice = catalog.get_user(alice.id).expect("ua");
    let bob = catalog.get_user(bob.id).expect("ub");

    let alice_personal = catalog
        .create_personal_collection(alice.id, "Alice Personal", None, None)
        .expect("personal");
    assert!(catalog
        .authorize_collection_access(
            Some(&alice),
            Some(alice_personal.id),
            PermissionLevel::Write
        )
        .is_ok());
    assert!(matches!(
        catalog.authorize_collection_access(
            Some(&bob),
            Some(alice_personal.id),
            PermissionLevel::Read
        ),
        Err(QueryError::Forbidden(_))
    ));

    let team_b_col = catalog
        .create_collection("Team B Private", None, None, None)
        .expect("tb col");
    catalog
        .set_collection_permission(grp_b.id, team_b_col.id, PermissionLevel::Write)
        .expect("tb perm");
    assert!(catalog
        .authorize_collection_access(Some(&bob), Some(team_b_col.id), PermissionLevel::Read)
        .is_ok());
    assert!(matches!(
        catalog.authorize_collection_access(
            Some(&alice),
            Some(team_b_col.id),
            PermissionLevel::Read
        ),
        Err(QueryError::Forbidden(_))
    ));

    // Deterministic tenant-isolated cache keys & explicit invalidation
    let compiled = compile_mbql(
        &json!({"query": {"source-table": "orders"}}),
        Dialect::Postgres,
    )
    .expect("compiled");
    let sb_a = vec![ActiveSandbox {
        table_name: "orders".into(),
        column_name: "tenant_id".into(),
        attribute_value: SqlValue::Text("acme".into()),
        allowed_fields: None,
    }];
    let sb_b = vec![ActiveSandbox {
        table_name: "orders".into(),
        column_name: "tenant_id".into(),
        attribute_value: SqlValue::Text("globex".into()),
        allowed_fields: None,
    }];
    let k_a = build_query_cache_key(1, Dialect::Postgres, &compiled, &[grp_a.id], false, &sb_a);
    let k_b = build_query_cache_key(1, Dialect::Postgres, &compiled, &[grp_b.id], false, &sb_b);
    assert_ne!(k_a, k_b);
    assert!(k_a.starts_with("db:1|"));

    let mut cache = QueryCache::new(16, Duration::from_secs(60));
    let dummy_resp = DatasetResponse {
        data: DatasetData {
            rows: vec![vec![json!(1)]],
            cols: Vec::new(),
            native_form: NativeForm {
                query: compiled.sql.clone(),
                params: Vec::new(),
            },
        },
        row_count: 1,
        status: "completed".into(),
        running_time: 0,
    };
    cache.put(k_a.clone(), dummy_resp.clone());
    cache.put(k_b.clone(), dummy_resp);
    assert_eq!(cache.invalidate_database(1), 2);
    assert!(cache.get(&k_a).is_none());
    assert_eq!(cache.stats().invalidations, 2);
}

fn arb_adversarial_json() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        (-1000i64..1000i64).prop_map(|i| json!(i)),
        prop_oneof![
            Just("field".to_string()),
            Just("case".to_string()),
            Just("coalesce".to_string()),
            Just("regex-match-first".to_string()),
            Just("datetime-add".to_string()),
            Just("datediff".to_string()),
            Just("offset".to_string()),
            Just("'; DROP TABLE orders; --".to_string()),
            Just("card__1".to_string()),
            Just("bad\0ident".to_string()),
            ".{0,24}",
        ]
        .prop_map(Value::String),
    ];
    leaf.prop_recursive(5, 48, 5, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..5).prop_map(Value::Array),
            prop::collection::btree_map(
                prop_oneof![
                    Just("source-table".to_string()),
                    Just("source-query".to_string()),
                    Just("fields".to_string()),
                    Just("filter".to_string()),
                    Just("breakout".to_string()),
                    Just("aggregation".to_string()),
                    Just("expressions".to_string()),
                    Just("order-by".to_string()),
                    Just("joins".to_string()),
                    Just("stages".to_string()),
                    Just("query".to_string()),
                    "[a-z_-]{1,10}",
                ],
                inner,
                0..4,
            )
            .prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

proptest! {
    #[test]
    fn prop_adversarial_mbql_json_tree_never_panics(tree in arb_adversarial_json()) {
        for dialect in [Dialect::Postgres, Dialect::Sqlite, Dialect::Mysql] {
            let _ = compile_mbql(&tree, dialect);
        }
    }

    #[test]
    fn prop_native_field_filter_sqli_always_parameterized(
        payload in "[a-zA-Z0-9 '\"`;()=*_/-]{1,40}"
    ) {
        let tpl = "SELECT * FROM orders WHERE {{ff}} [[AND status = {{st}}]]";
        let mut tags = BTreeMap::new();
        tags.insert("ff".into(), TemplateTag {
            name: "ff".into(),
            param_type: Some(NativeParamType::Dimension),
            required: None,
            default: None,
            dimension: Some(json!(["field", "note"])),
            table: Some("orders".into()),
        });
        let mut vars = BTreeMap::new();
        let marked = format!("SQLI_MARK_{payload}_DROP_TABLE");
        vars.insert("ff".into(), json!({"operator": "contains", "value": marked}));
        vars.insert("st".into(), json!(marked));
        for dialect in [Dialect::Postgres, Dialect::Sqlite, Dialect::Mysql] {
            let compiled = compile_native_sql(tpl, &vars, &tags, dialect).expect("ff compiles");
            prop_assert!(!compiled.sql.contains("SQLI_MARK_"));
            prop_assert_eq!(compiled.params.len(), 2);
        }
    }

    #[test]
    fn prop_csv_xlsx_formula_injection_always_neutralized(
        prefix in prop_oneof![Just('='), Just('+'), Just('-'), Just('@'), Just('\t'), Just('\r')],
        tail in "[a-zA-Z0-9 ()'\"_,;|&<>]{0,30}"
    ) {
        let cell = format!("{prefix}{tail}");
        let sanitized = sanitize_spreadsheet_cell(&cell);
        prop_assert!(sanitized.starts_with('\''));

        let ds = DatasetResponse {
            data: DatasetData {
                cols: vec![DatasetColumn {
                    name: "c".into(),
                    display_name: "c".into(),
                    base_type: "type/Text".into(),
                    effective_type: "type/Text".into(),
                    source: "native".into(),
                }],
                rows: vec![vec![Value::String(cell)]],
                native_form: NativeForm { query: "SELECT 1".into(), params: Vec::new() },
            },
            row_count: 1,
            status: "completed".into(),
            running_time: 0,
        };
        let csv = dataset_to_csv(&ds).expect("csv");
        let data_line = csv.lines().nth(1).unwrap_or("");
        prop_assert!(data_line.starts_with('\'') || data_line.starts_with("\"'"));
        let xlsx = dataset_to_xlsx(&ds).expect("xlsx");
        prop_assert!(xlsx.starts_with(b"PK\x03\x04"));
        let txt = String::from_utf8_lossy(&xlsx);
        prop_assert!(txt.contains("<t>&apos;"));
    }

    #[test]
    fn prop_json_nesting_depth_enforces_bound(depth in 1usize..50) {
        let mut payload = String::new();
        for _ in 0..depth {
            payload.push('[');
        }
        payload.push('1');
        for _ in 0..depth {
            payload.push(']');
        }
        let res = validate_json_nesting_depth(payload.as_bytes(), 32);
        if depth <= 32 {
            prop_assert!(res.is_ok());
        } else {
            prop_assert!(res.is_err());
        }
    }

    #[test]
    fn prop_csv_parser_never_panics_on_arbitrary_bytes(
        raw in prop::collection::vec(any::<u8>(), 0..512)
    ) {
        let limits = metabase_rs_core::CsvUploadLimits {
            max_bytes: 256,
            max_rows: 32,
            max_cols: 16,
        };
        let res = metabase_rs_core::parse_and_infer_csv("fuzz_table", &raw, limits);
        if raw.len() > 256 {
            prop_assert!(matches!(res, Err(QueryError::PayloadTooLarge(_))));
        }
    }

    #[test]
    fn prop_csv_identifier_sanitization_always_safe_ascii(
        raw in "[ -~]{1,80}"
    ) {
        if let Ok(ident) = metabase_rs_core::sanitize_sql_identifier(&raw, "c", true) {
            prop_assert!(!ident.is_empty());
            prop_assert!(ident.len() <= 63);
            let first = ident.as_bytes()[0];
            prop_assert!(first.is_ascii_lowercase() || first == b'_');
            prop_assert!(ident.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'));
        }
    }

    #[test]
    fn prop_audit_secret_redaction_never_leaks_credentials(
        secret_val in "[a-zA-Z0-9!@#$%^&*_-]{6,32}"
    ) {
        let detail = json!({
            "email": "user@example.com",
            "password": secret_val,
            "session_token": secret_val,
            "nested": {
                "api_key": secret_val,
                "authorization": format!("Bearer {secret_val}"),
                "safe": "visible"
            }
        });
        let sanitized = metabase_rs_core::sanitize_audit_detail(&detail);
        let serialized = serde_json::to_string(&sanitized).expect("serialize");
        prop_assert!(!serialized.contains(&secret_val));
        prop_assert_eq!(&sanitized["email"], "user@example.com");
        prop_assert_eq!(&sanitized["password"], "[REDACTED]");
        prop_assert_eq!(&sanitized["session_token"], "[REDACTED]");
        prop_assert_eq!(&sanitized["nested"]["api_key"], "[REDACTED]");
        prop_assert_eq!(&sanitized["nested"]["safe"], "visible");
    }

    #[test]
    fn prop_pivot_grouping_sets_never_panics_and_includes_detail_and_grand_total(
        n_breakouts in 1usize..=5
    ) {
        let (rows, cols) = metabase_rs_core::resolve_pivot_axes(n_breakouts, &[], &[]).expect("axes");
        let sets = metabase_rs_core::compute_pivot_grouping_sets(n_breakouts, &rows, &cols);
        prop_assert!(sets.contains_key(&0));
        let grand_mask = (1u64 << n_breakouts) - 1;
        prop_assert!(sets.contains_key(&grand_mask));
        prop_assert!(sets[&grand_mask].is_empty());
    }
}

#[test]
fn mbql_conditional_aggregations_count_where_sum_where_share_live_sqlite() {
    let engine = SqliteEngine::in_memory().expect("sqlite");
    engine
        .execute_batch(
            "CREATE TABLE orders (id INTEGER PRIMARY KEY, region TEXT, status TEXT, revenue REAL);
             INSERT INTO orders VALUES
                (1, 'EU', 'paid', 400.0),
                (2, 'EU', 'paid', 200.0),
                (3, 'EU', 'refunded', 100.0),
                (4, 'EU', 'paid', 300.0),
                (5, 'US', 'paid', 500.0),
                (6, 'US', 'refunded', 50.0);",
        )
        .expect("seed");

    let q = json!({
        "type": "query",
        "query": {
            "source-table": "orders",
            "breakout": [["field", "region"]],
            "aggregation": [
                ["aggregation-options", ["count-where", ["=", ["field", "status"], "paid"]], {"display-name": "paid_cnt"}],
                ["aggregation-options", ["sum-where", ["field", "revenue"], ["=", ["field", "status"], "paid"]], {"display-name": "paid_rev"}],
                ["aggregation-options", ["share", ["=", ["field", "status"], "paid"]], {"display-name": "paid_share"}]
            ],
            "order-by": [["asc", ["field", "region"]]]
        }
    });

    let pg = compile_mbql(&q, Dialect::Postgres).expect("pg compile");
    assert!(pg
        .sql
        .contains("COUNT(CASE WHEN \"status\" = $1 THEN 1 END)"));
    assert!(pg
        .sql
        .contains("SUM(CASE WHEN \"status\" = $2 THEN \"revenue\" ELSE 0 END)"));
    assert!(pg.sql.contains("NULLIF(COUNT(*), 0)"));
    assert_eq!(pg.params.len(), 3);

    let resp = engine.execute_dataset_request(&q).expect("exec");
    assert_eq!(resp.row_count, 2);
    assert_eq!(resp.data.rows[0][0], json!("EU"));
    assert_eq!(resp.data.rows[0][1], json!(3));
    assert_eq!(resp.data.rows[0][2], json!(900.0));
    assert_eq!(resp.data.rows[0][3], json!(0.75));
    assert_eq!(resp.data.rows[1][0], json!("US"));
    assert_eq!(resp.data.rows[1][1], json!(1));
    assert_eq!(resp.data.rows[1][2], json!(500.0));
    assert_eq!(resp.data.rows[1][3], json!(0.5));
}

#[test]
fn mbql_median_percentile_and_having_filters_live_sqlite() {
    let engine = SqliteEngine::in_memory().expect("sqlite");
    engine
        .execute_batch(
            "CREATE TABLE orders (id INTEGER PRIMARY KEY, tenant TEXT, status TEXT, revenue REAL);
             INSERT INTO orders VALUES
                (1, 'acme', 'paid', 100.0),
                (2, 'acme', 'paid', 200.0),
                (3, 'acme', 'paid', 400.0),
                (4, 'acme', 'paid', 900.0),
                (5, 'globex', 'paid', 50.0),
                (6, 'globex', 'refunded', 10.0);",
        )
        .expect("seed");

    let q = json!({
        "type": "query",
        "query": {
            "source-table": "orders",
            "breakout": [["field", "tenant"]],
            "aggregation": [
                ["sum", ["field", "revenue"]],
                ["median", ["field", "revenue"]],
                ["percentile", ["field", "revenue"], 0.75],
                ["count-where", ["=", ["field", "status"], "paid"]]
            ],
            "having": [
                "and",
                [">", ["aggregation", 0], 500.0],
                [">=", ["aggregation", 3], 2]
            ],
            "order-by": [["desc", ["aggregation", 0]]]
        }
    });

    let pg = compile_mbql(&q, Dialect::Postgres).expect("pg compile");
    assert!(pg
        .sql
        .contains("PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY \"revenue\")"));
    assert!(pg
        .sql
        .contains("PERCENTILE_CONT(0.75) WITHIN GROUP (ORDER BY \"revenue\")"));
    assert!(pg.sql.contains(
        "HAVING (SUM(\"revenue\") > $2 AND COUNT(CASE WHEN \"status\" = $3 THEN 1 END) >= $4)"
    ));
    assert_eq!(pg.params.len(), 4);

    let resp = engine.execute_dataset_request(&q).expect("sqlite exec");
    assert_eq!(resp.row_count, 1);
    assert_eq!(resp.data.rows[0][0], json!("acme"));
    assert_eq!(resp.data.rows[0][1], json!(1600.0));
    assert_eq!(resp.data.rows[0][2], json!(300.0)); // median of [100,200,400,900] = 300.0
    assert_eq!(resp.data.rows[0][3], json!(525.0)); // p75 of [100,200,400,900] = 400 + 0.25*(900-400) = 525.0
    assert_eq!(resp.data.rows[0][4], json!(4));
}

#[test]
fn mbql_having_field_sandbox_defense() {
    let catalog = Catalog::in_memory().expect("catalog");
    let engine = SqliteEngine::in_memory().expect("sqlite");
    engine
        .execute_batch(
            "CREATE TABLE orders (id INTEGER PRIMARY KEY, tenant_id TEXT, revenue REAL, cost REAL);
             INSERT INTO orders VALUES (1, 'acme', 400.0, 100.0);",
        )
        .expect("seed");
    let db = catalog
        .register_sqlite_database("SB Having", ":memory:")
        .expect("db");
    let _ = catalog
        .sync_sqlite_connection(db.id, engine.connection())
        .expect("sync");
    let grp = catalog.create_group("SB Group").expect("grp");
    let u = catalog
        .create_user("u@sb.local", "U", "S", "pw", false)
        .expect("u");
    catalog.add_user_to_group(u.id, grp.id).expect("add");
    catalog
        .set_user_attribute(u.id, "tenant_id", "acme")
        .expect("attr");
    let u = catalog.get_user(u.id).expect("u");
    catalog
        .set_table_permission(grp.id, db.id, "orders", PermissionLevel::Read)
        .expect("perm");
    catalog
        .set_table_sandbox(&TableSandboxPolicy {
            group_id: grp.id,
            database_id: db.id,
            table_name: "orders".into(),
            column_name: "tenant_id".into(),
            attribute_key: "tenant_id".into(),
            allowed_fields: Some(vec!["id".into(), "tenant_id".into(), "revenue".into()]),
        })
        .expect("sb");

    // Trying to leak restricted `cost` column via HAVING must be Forbidden!
    let res = catalog.authorize_and_prepare_query(
        Some(&u),
        db.id,
        &json!({
            "type": "query",
            "query": {
                "source-table": "orders",
                "breakout": [["field", "tenant_id"]],
                "aggregation": [["sum", ["field", "revenue"]]],
                "having": [">", ["sum", ["field", "cost"]], 50.0]
            }
        }),
        Dialect::Sqlite,
    );
    assert!(matches!(res, Err(QueryError::Forbidden(_))));
}

#[test]
fn pivot_table_2d_subtotals_grand_total_and_non_additive_metrics() {
    let engine = SqliteEngine::in_memory().expect("sqlite");
    engine
        .execute_batch(
            "CREATE TABLE sales (id INTEGER PRIMARY KEY, region TEXT, channel TEXT, customer TEXT, amount REAL);
             INSERT INTO sales VALUES
                (1, 'EU', 'web', 'c1', 100.0),
                (2, 'EU', 'web', 'c2', 300.0),
                (3, 'EU', 'direct', 'c1', 500.0),
                (4, 'US', 'web', 'c3', 200.0),
                (5, 'US', 'direct', 'c1', 700.0);",
        )
        .expect("seed");

    let req = json!({
        "type": "query",
        "pivot_rows": [0],
        "pivot_cols": [1],
        "query": {
            "source-table": "sales",
            "breakout": [["field", "region"], ["field", "channel"]],
            "aggregation": [
                ["sum", ["field", "amount"]],
                ["distinct", ["field", "customer"]],
                ["median", ["field", "amount"]]
            ]
        }
    });

    let (rows_ax, cols_ax, bo_cnt) =
        metabase_rs_core::extract_pivot_axes_from_request(&req).expect("axes");
    assert_eq!(rows_ax, vec![0]);
    assert_eq!(cols_ax, vec![1]);
    assert_eq!(bo_cnt, 2);

    // PostgreSQL emits native GROUPING SETS
    let pg = metabase_rs_core::compile_pivot_mbql(&req, &rows_ax, &cols_ax, Dialect::Postgres)
        .expect("pg pivot");
    assert!(pg.sql.contains("GROUP BY GROUPING SETS"));
    assert!(pg.sql.contains("\"pivot-grouping\""));

    // SQLite executes exact UNION ALL grouping branches
    let sq = metabase_rs_core::compile_pivot_mbql(&req, &rows_ax, &cols_ax, Dialect::Sqlite)
        .expect("sqlite pivot");
    let ds = engine.execute_compiled(&sq).expect("exec pivot");
    let pivot = metabase_rs_core::build_pivot_response(ds, rows_ax, cols_ax, bo_cnt);

    // 4 detail cells + 2 row subtotals + 2 col subtotals + 1 grand total = 9 rows
    assert_eq!(pivot.pivot.detail_row_count, 4);
    assert_eq!(pivot.pivot.subtotal_row_count, 4);
    assert_eq!(pivot.pivot.grouping_bitmasks, vec![0, 1, 2, 3]);
    // Grand total: sum=1800, distinct customers=3 (NOT 2+1+1+1=5!), median of [100,200,300,500,700]=300.0!
    let gt = pivot.pivot.grand_total.expect("grand total");
    assert_eq!(
        gt,
        vec![
            Value::Null,
            Value::Null,
            json!(1800.0),
            json!(3),
            json!(300.0),
            json!(3)
        ]
    );
}

#[test]
fn csv_upload_schema_inference_sanitization_413_caps_and_sqlite_sandbox() {
    let csv = "\u{feff}Order ID,Tenant Name,Revenue ($),Is Paid,Order Date,Created At,Zip Code\n\
               1,acme,250.50,true,2025-01-15,2025-01-15 10:30:00,02138\n\
               2,globex,100,false,2025-02-20,2025-02-20T14:00:00Z,00700\n\
               3,acme,,true,2025-03-01,,10001\n";

    let parsed = metabase_rs_core::parse_and_infer_csv(
        "2025 Sales; DROP TABLE x;--",
        csv.as_bytes(),
        metabase_rs_core::CsvUploadLimits::default(),
    )
    .expect("parse csv");
    assert_eq!(parsed.table_name, "t_2025_sales_drop_table_x");
    assert_eq!(parsed.rows.len(), 3);
    assert_eq!(parsed.columns[0].name, "order_id");
    assert_eq!(
        parsed.columns[0].inferred_type,
        metabase_rs_core::CsvColumnType::Integer
    );
    assert_eq!(parsed.columns[1].name, "tenant_name");
    assert_eq!(
        parsed.columns[1].inferred_type,
        metabase_rs_core::CsvColumnType::Text
    );
    assert_eq!(parsed.columns[2].name, "revenue");
    assert_eq!(
        parsed.columns[2].inferred_type,
        metabase_rs_core::CsvColumnType::Float
    );
    assert!(parsed.columns[2].nullable);
    assert_eq!(
        parsed.columns[3].inferred_type,
        metabase_rs_core::CsvColumnType::Boolean
    );
    assert_eq!(
        parsed.columns[4].inferred_type,
        metabase_rs_core::CsvColumnType::Date
    );
    assert_eq!(
        parsed.columns[5].inferred_type,
        metabase_rs_core::CsvColumnType::Timestamp
    );
    // Leading zeros preserved as Text!
    assert_eq!(
        parsed.columns[6].inferred_type,
        metabase_rs_core::CsvColumnType::Text
    );

    // Enforce 413 PayloadTooLarge on oversized rows/bytes
    let cap_err = metabase_rs_core::parse_and_infer_csv(
        "small",
        csv.as_bytes(),
        metabase_rs_core::CsvUploadLimits {
            max_bytes: 1024,
            max_rows: 2,
            max_cols: 16,
        },
    );
    assert!(matches!(cap_err, Err(QueryError::PayloadTooLarge(_))));

    // Ingest into SQLite and immediately query via MBQL + Native SQL + sandbox
    let engine = SqliteEngine::in_memory().expect("sqlite");
    let summary =
        metabase_rs_core::ingest_csv_sqlite(engine.connection(), &parsed, true).expect("ingest");
    assert_eq!(summary.row_count, 3);

    let catalog = Catalog::in_memory().expect("catalog");
    let db = catalog
        .register_sqlite_database("CSV DB", ":memory:")
        .expect("db");
    let _ = catalog
        .sync_sqlite_connection(db.id, engine.connection())
        .expect("sync");
    let grp = catalog.create_group("CSV Tenants").expect("grp");
    let u = catalog
        .create_user("acme@csv.local", "A", "C", "pw", false)
        .expect("u");
    catalog.add_user_to_group(u.id, grp.id).expect("add");
    catalog
        .set_user_attribute(u.id, "tenant", "acme")
        .expect("attr");
    let u = catalog.get_user(u.id).expect("u");
    catalog
        .set_table_permission(grp.id, db.id, &parsed.table_name, PermissionLevel::Read)
        .expect("perm");
    catalog
        .set_table_sandbox(&TableSandboxPolicy {
            group_id: grp.id,
            database_id: db.id,
            table_name: parsed.table_name.clone(),
            column_name: "tenant_name".into(),
            attribute_key: "tenant".into(),
            allowed_fields: Some(vec![
                "order_id".into(),
                "tenant_name".into(),
                "revenue".into(),
            ]),
        })
        .expect("sb");

    let prep = catalog
        .authorize_and_prepare_query(
            Some(&u),
            db.id,
            &json!({"type": "query", "query": {"source-table": parsed.table_name, "aggregation": [["count"], ["sum", ["field", "revenue"]]]}}),
            Dialect::Sqlite,
        )
        .expect("prep");
    let resp = engine.execute_compiled(&prep.compiled).expect("exec");
    assert_eq!(resp.data.rows, vec![vec![json!(2), json!(250.5)]]);
}

#[test]
fn xray_auto_dashboard_generation_and_sandbox_isolation() {
    let engine = SqliteEngine::in_memory().expect("sqlite");
    engine
        .execute_batch(
            "CREATE TABLE orders (
                id INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                status TEXT NOT NULL,
                revenue REAL NOT NULL,
                cost REAL NOT NULL,
                order_date TEXT NOT NULL
            );
            INSERT INTO orders VALUES
                (1, 'acme', 'paid', 100.0, 20.0, '2025-01-10'),
                (2, 'acme', 'paid', 300.0, 60.0, '2025-02-12'),
                (3, 'acme', 'refunded', 50.0, 10.0, '2025-02-20'),
                (4, 'globex', 'paid', 900.0, 200.0, '2025-03-01');",
        )
        .expect("seed");

    let catalog = Catalog::in_memory().expect("catalog");
    let db = catalog
        .register_sqlite_database("XRay DB", ":memory:")
        .expect("db");
    let meta = catalog
        .sync_sqlite_connection(db.id, engine.connection())
        .expect("sync");
    let orders_tbl_id = meta
        .tables
        .iter()
        .find(|t| t.name == "orders")
        .expect("orders")
        .id;

    // 1. Admin X-Ray sees all 4 rows, KPIs, time-series, category breakdown & histogram
    let admin = catalog
        .ensure_admin_user("admin@xray.local", "pw")
        .expect("admin");
    let xray_admin = metabase_rs_core::generate_xray_dashboard(
        &catalog,
        &engine,
        Some(&admin),
        orders_tbl_id,
        true,
    )
    .expect("xray admin");
    assert!(!xray_admin.sandboxed);
    assert!(xray_admin.dashboard_id.is_some());
    assert_eq!(xray_admin.stats.row_count, 4);
    assert_eq!(xray_admin.stats.measure_sum, Some(1350.0));
    let kinds: Vec<&str> = xray_admin.cards.iter().map(|c| c.kind.as_str()).collect();
    assert!(kinds.contains(&"kpi"));
    assert!(kinds.contains(&"time_series"));
    assert!(kinds.contains(&"category_breakdown"));
    assert!(kinds.contains(&"histogram"));

    // 2. Sandboxed Acme user sees ONLY Acme's 3 rows (sum=450.0) and NEVER hidden `cost`
    let grp = catalog.create_group("XRay Tenants").expect("grp");
    let u = catalog
        .create_user("acme@xray.local", "A", "X", "pw", false)
        .expect("u");
    catalog.add_user_to_group(u.id, grp.id).expect("add");
    catalog
        .set_user_attribute(u.id, "tenant_id", "acme")
        .expect("attr");
    let u = catalog.get_user(u.id).expect("u");
    catalog
        .set_table_permission(grp.id, db.id, "orders", PermissionLevel::Read)
        .expect("perm");
    catalog
        .set_table_sandbox(&TableSandboxPolicy {
            group_id: grp.id,
            database_id: db.id,
            table_name: "orders".into(),
            column_name: "tenant_id".into(),
            attribute_key: "tenant_id".into(),
            allowed_fields: Some(vec![
                "id".into(),
                "tenant_id".into(),
                "status".into(),
                "revenue".into(),
                "order_date".into(),
            ]),
        })
        .expect("sb");

    let xray_acme = metabase_rs_core::generate_xray_dashboard(
        &catalog,
        &engine,
        Some(&u),
        orders_tbl_id,
        false,
    )
    .expect("xray acme");
    assert!(xray_acme.sandboxed);
    assert_eq!(xray_acme.stats.row_count, 3);
    assert_eq!(xray_acme.stats.measure_sum, Some(450.0));
    let serialized = serde_json::to_string(&xray_acme).expect("json");
    assert!(!serialized.contains("globex"));
    assert!(!serialized.contains("\"cost\""));
}

#[test]
fn audit_secret_redaction_and_prometheus_metrics_exposition() {
    let catalog = Catalog::in_memory().expect("catalog");
    let entry = catalog
        .record_audit_event(
            None,
            "login_failed",
            None,
            Some("user"),
            None,
            &json!({
                "email": "attacker@example.com",
                "password": "SuperSecretPassword123!",
                "session_token": "tok_live_999999",
                "reason": "invalid credentials"
            }),
            "auth_failed",
            2,
        )
        .expect("record");
    assert_eq!(entry.detail["password"], "[REDACTED]");
    assert_eq!(entry.detail["session_token"], "[REDACTED]");
    let logs = catalog
        .list_audit_logs_filtered(Some("login_failed"), Some("auth_failed"), 10)
        .expect("list");
    assert_eq!(logs.len(), 1);
    let dumped = serde_json::to_string(&logs).expect("json");
    assert!(!dumped.contains("SuperSecretPassword123!"));
    assert!(!dumped.contains("tok_live_999999"));

    let metrics = metabase_rs_core::MetricsRegistry::new();
    metrics.record_http_request("POST", "/api/dataset", 200);
    metrics.record_http_request("GET", "/api/dashboard/42", 200);
    metrics.record_query_ok(false, 2_500);
    metrics.record_query_ok(true, 180);
    metrics.record_query_denied(500);
    metrics.record_auth_failure();
    metrics.record_csv_upload(true);
    metrics.record_xray_dashboard();
    metrics.record_pivot_query();

    let cache_stats = metabase_rs_core::CacheStats {
        entries: 5,
        hits: 3,
        misses: 1,
        evictions: 0,
        invalidations: 0,
    };
    let prom = metrics.render_prometheus(&cache_stats, 4);
    assert!(prom.contains("metabase_rs_http_requests_total{method=\"GET\",route=\"/api/dashboard/:id\",status=\"200\"} 1"));
    assert!(prom.contains("metabase_rs_cache_hit_ratio 0.750000"));
    assert!(prom.contains("metabase_rs_active_sessions 4"));
    assert!(prom.contains("metabase_rs_sandbox_denials_total 1"));
    assert!(prom.contains("metabase_rs_auth_failures_total 1"));
    assert!(prom.contains("metabase_rs_csv_uploads_total{status=\"ok\"} 1"));
    assert!(prom.contains("metabase_rs_xray_dashboards_total 1"));
    assert!(prom.contains("metabase_rs_pivot_queries_total 1"));
    assert!(prom.contains("metabase_rs_query_duration_seconds_bucket{le=\"0.001\"} 2"));
    assert!(prom.contains("metabase_rs_query_duration_seconds_count 3"));
}

// =============================================================================
// Pass 6 Unit & Proptest Suite:
// - Signed HS256 JWT Static Embedding & Locked Param Isolation
// - Multi-Card Dashboard Filter Wiring & Cross-Filtering
// - GitOps YAML Catalog Serialization (Secret Redaction, Idempotent Import, Path Confinement)
// - Scheduled Pulse / Cron / Anomaly / JSON+CSV+XLSX Attachments / SSRF Guard
// =============================================================================

#[test]
fn embed_jwt_hs256_sign_verify_and_adversarial_security() {
    use metabase_rs_core::{
        base64url_encode, resolve_embed_params, sign_embed_token, verify_embed_token,
        verify_embed_token_for_card, verify_embed_token_for_dashboard,
        verify_embed_token_for_resource, EmbedResource, EmbedTokenClaims,
    };

    let secret = "super-secret-hs256-embedding-key-2026";
    let now = 1_750_000_000i64;
    let mut locked = BTreeMap::new();
    locked.insert("tenant_id".to_string(), json!(42));
    locked.insert("region".to_string(), json!("FR"));

    let claims = EmbedTokenClaims {
        resource: EmbedResource::Dashboard(7),
        params: locked.clone(),
        exp: now + 600,
        iat: Some(now),
        user_id: Some(3),
    };
    let jwt = sign_embed_token(&claims, secret).expect("sign jwt");
    assert_eq!(jwt.split('.').count(), 3);

    let verified = verify_embed_token(&jwt, secret, now).expect("verify jwt");
    assert_eq!(verified, claims);
    assert_eq!(
        verify_embed_token_for_dashboard(&jwt, secret, now)
            .expect("dash")
            .0,
        7
    );
    assert!(
        verify_embed_token_for_resource(&jwt, secret, EmbedResource::Dashboard(7), now).is_ok()
    );

    // Wrong resource type or mismatched resource ID -> 403 Forbidden
    assert!(matches!(
        verify_embed_token_for_card(&jwt, secret, now),
        Err(QueryError::Forbidden(_))
    ));
    assert!(matches!(
        verify_embed_token_for_resource(&jwt, secret, EmbedResource::Dashboard(8), now),
        Err(QueryError::Forbidden(_))
    ));

    // Expired token -> 401 Unauthorized
    assert!(matches!(
        verify_embed_token(&jwt, secret, now + 600),
        Err(QueryError::Unauthorized(_))
    ));
    assert!(matches!(
        verify_embed_token(&jwt, secret, now + 601),
        Err(QueryError::Unauthorized(_))
    ));

    // Wrong signing secret -> 401 Unauthorized
    assert!(matches!(
        verify_embed_token(&jwt, "wrong-secret", now),
        Err(QueryError::Unauthorized(_))
    ));

    // Tampered payload -> 401 Unauthorized
    let parts: Vec<&str> = jwt.split('.').collect();
    let tampered_payload = base64url_encode(
        br#"{"resource":{"dashboard":7},"params":{"tenant_id":999},"exp":1750000600}"#,
    );
    let tampered_jwt = format!("{}.{}.{}", parts[0], tampered_payload, parts[2]);
    assert!(matches!(
        verify_embed_token(&tampered_jwt, secret, now),
        Err(QueryError::Unauthorized(_))
    ));

    // `alg: none` attack (empty sig AND forged sig) -> 401 Unauthorized
    let alg_none_hdr = base64url_encode(br#"{"alg":"none","typ":"JWT"}"#);
    let alg_none_empty = format!("{alg_none_hdr}.{}.", parts[1]);
    assert!(matches!(
        verify_embed_token(&alg_none_empty, secret, now),
        Err(QueryError::Unauthorized(_))
    ));
    let alg_none_with_sig = format!("{alg_none_hdr}.{}.{}", parts[1], parts[2]);
    assert!(matches!(
        verify_embed_token(&alg_none_with_sig, secret, now),
        Err(QueryError::Unauthorized(_))
    ));

    // Locked parameter isolation: query string MUST NEVER override locked JWT params!
    let mut bad_qs = BTreeMap::new();
    bad_qs.insert("tenant_id".to_string(), "999".to_string());
    assert!(matches!(
        resolve_embed_params(&locked, &bad_qs),
        Err(QueryError::Forbidden(_))
    ));
    let mut bad_case_qs = BTreeMap::new();
    bad_case_qs.insert("TENANT_ID".to_string(), "999".to_string());
    assert!(matches!(
        resolve_embed_params(&locked, &bad_case_qs),
        Err(QueryError::Forbidden(_))
    ));

    // Unlocked query param merges cleanly without affecting locked params
    let mut ok_qs = BTreeMap::new();
    ok_qs.insert("status".to_string(), "paid".to_string());
    let merged = resolve_embed_params(&locked, &ok_qs).expect("merge unlocked");
    assert_eq!(merged.get("tenant_id"), Some(&json!(42)));
    assert_eq!(merged.get("region"), Some(&json!("FR")));
    assert_eq!(merged.get("status"), Some(&json!("paid")));
}

#[test]
fn dashboard_multicard_filter_wiring_and_cross_filtering() {
    use metabase_rs_core::{execute_dashboard_with_driver, CrossFilterSelection};

    let engine = seed_sales_db();
    let catalog = Catalog::in_memory().expect("catalog");
    let db = catalog
        .register_sqlite_database("Sales", ":memory:")
        .expect("db");
    catalog
        .sync_sqlite_connection(db.id, engine.connection())
        .expect("sync");
    let admin = catalog
        .ensure_admin_user("admin@dash.local", "dashpass")
        .expect("admin");

    // Card 1: MBQL aggregation joined with users (filtered by date_range, region, customer_tier)
    let mbql_card = catalog
        .create_card(
            &CreateCardInput {
                name: "MBQL Revenue by Country".into(),
                description: None,
                collection_id: None,
                database_id: Some(db.id),
                dataset_query: json!({
                    "database": db.id,
                    "type": "query",
                    "query": {
                        "source-table": "orders",
                        "joins": [{
                            "source-table": "users",
                            "alias": "u",
                            "strategy": "inner-join",
                            "condition": ["=", ["field", "user_id"], ["field", "id", {"join-alias": "u"}]]
                        }],
                        "filter": ["=", ["field", "status"], "paid"],
                        "breakout": [["field", "country", {"join-alias": "u"}]],
                        "aggregation": [["sum", ["field", "revenue"]]],
                        "order-by": [["asc", ["field", "country", {"join-alias": "u"}]]]
                    }
                }),
                display: "bar".into(),
                visualization_settings: json!({}),
                is_model: false,
            },
            Some(admin.id),
        )
        .expect("mbql card");

    // Card 2: Native SQL with scalar {{tier}} + optional clause
    let native_var_card = catalog
        .create_card(
            &CreateCardInput {
                name: "Native Paid Orders by Tier".into(),
                description: None,
                collection_id: None,
                database_id: Some(db.id),
                dataset_query: json!({
                    "database": db.id,
                    "type": "native",
                    "native": {
                        "query": "SELECT COUNT(*) AS cnt, SUM(o.revenue) AS rev FROM orders o JOIN users u ON o.user_id = u.id WHERE o.status = 'paid' [[AND u.tier = {{tier}}]]",
                        "template-tags": {
                            "tier": {"name": "tier", "type": "text"}
                        }
                    }
                }),
                display: "scalar".into(),
                visualization_settings: json!({}),
                is_model: false,
            },
            Some(admin.id),
        )
        .expect("native var card");

    // Card 3: Native SQL with Field Filters ({{order_date}} + {{region_ff}})
    let native_ff_card = catalog
        .create_card(
            &CreateCardInput {
                name: "Native Field Filter Detail".into(),
                description: None,
                collection_id: None,
                database_id: Some(db.id),
                dataset_query: json!({
                    "database": db.id,
                    "type": "native",
                    "native": {
                        "query": "SELECT u.country, SUM(o.revenue) AS total_rev FROM orders o JOIN users u ON o.user_id = u.id WHERE o.status = 'paid' AND {{order_date}} AND {{region_ff}} GROUP BY u.country ORDER BY u.country",
                        "template-tags": {
                            "order_date": {
                                "name": "order_date",
                                "type": "dimension",
                                "dimension": ["field", "created_at", {"table": "o"}]
                            },
                            "region_ff": {
                                "name": "region_ff",
                                "type": "dimension",
                                "dimension": ["field", "country", {"table": "u"}]
                            }
                        }
                    }
                }),
                display: "table".into(),
                visualization_settings: json!({}),
                is_model: false,
            },
            Some(admin.id),
        )
        .expect("native ff card");

    let dash = catalog
        .create_dashboard(
            &CreateDashboardInput {
                name: "Executive Cross-Filter Board".into(),
                description: Some("Heterogeneous MBQL + Native SQL + Field Filters".into()),
                collection_id: None,
                parameters: vec![
                    json!({"id": "p_date", "slug": "date_range", "name": "Date Range", "type": "date/range"}),
                    json!({"id": "p_region", "slug": "region", "name": "Region", "type": "category"}),
                    json!({"id": "p_tier", "slug": "customer_tier", "name": "Customer Tier", "type": "category"}),
                ],
            },
            Some(admin.id),
        )
        .expect("dash");

    let dc1 = catalog
        .add_card_to_dashboard(
            dash.id,
            &AddDashcardInput {
                card_id: mbql_card.id,
                row: 0,
                col: 0,
                size_x: 6,
                size_y: 4,
                parameter_mappings: vec![
                    ParameterMapping {
                        parameter_id: "p_date".into(),
                        card_id: Some(mbql_card.id),
                        target: json!(["dimension", ["field", "created_at"]]),
                    },
                    ParameterMapping {
                        parameter_id: "p_region".into(),
                        card_id: Some(mbql_card.id),
                        target: json!(["dimension", ["field", "country", {"join-alias": "u"}]]),
                    },
                    ParameterMapping {
                        parameter_id: "p_tier".into(),
                        card_id: Some(mbql_card.id),
                        target: json!(["dimension", ["field", "tier", {"join-alias": "u"}]]),
                    },
                ],
                visualization_settings: json!({}),
            },
        )
        .expect("dc1");

    catalog
        .add_card_to_dashboard(
            dash.id,
            &AddDashcardInput {
                card_id: native_var_card.id,
                row: 0,
                col: 6,
                size_x: 6,
                size_y: 4,
                parameter_mappings: vec![ParameterMapping {
                    parameter_id: "p_tier".into(),
                    card_id: Some(native_var_card.id),
                    target: json!(["variable", ["template-tag", "tier"]]),
                }],
                visualization_settings: json!({}),
            },
        )
        .expect("dc2");

    catalog
        .add_card_to_dashboard(
            dash.id,
            &AddDashcardInput {
                card_id: native_ff_card.id,
                row: 4,
                col: 0,
                size_x: 12,
                size_y: 4,
                parameter_mappings: vec![
                    ParameterMapping {
                        parameter_id: "p_date".into(),
                        card_id: Some(native_ff_card.id),
                        target: json!(["dimension", ["template-tag", "order_date"]]),
                    },
                    ParameterMapping {
                        parameter_id: "p_region".into(),
                        card_id: Some(native_ff_card.id),
                        target: json!(["dimension", ["template-tag", "region_ff"]]),
                    },
                ],
                visualization_settings: json!({}),
            },
        )
        .expect("dc3");

    // 1. Single multi-card execution mapping date_range + region + customer_tier across all 3 cards
    let mut pmap = BTreeMap::new();
    pmap.insert("date_range".into(), json!("2025-01-01~2025-02-15"));
    pmap.insert("region".into(), json!(["FR", "US"]));
    pmap.insert("customer_tier".into(), json!("enterprise"));

    let exec = execute_dashboard_with_driver(
        &catalog,
        &engine,
        Some(&admin),
        dash.id,
        &[],
        Some(&pmap),
        &[],
        false,
    )
    .expect("exec dash");
    assert_eq!(exec.card_count, 3);
    assert_eq!(exec.failed_count, 0);
    // Card 1 (MBQL): Alice (FR, enterprise) orders 101 (200) + 102 (300) in Jan 1..Feb 15 = 500
    assert_eq!(
        exec.cards[0].dataset.as_ref().expect("ds0").data.rows,
        vec![vec![json!("FR"), json!(500.0)]]
    );
    // Card 2 (Native scalar {{tier}}): enterprise paid orders = 2 orders, 500.0
    assert_eq!(
        exec.cards[1].dataset.as_ref().expect("ds1").data.rows,
        vec![vec![json!(2), json!(500.0)]]
    );
    // Card 3 (Native Field Filters): FR in Jan 1..Feb 15 = 500.0 (US order 103 is 2025-02-20, outside range!)
    assert_eq!(
        exec.cards[2].dataset.as_ref().expect("ds2").data.rows,
        vec![vec![json!("FR"), json!(500.0)]]
    );

    // 2. Cross-filter click on dc1 selecting region = "US" with exclude_source = true
    let cf_exec = execute_dashboard_with_driver(
        &catalog,
        &engine,
        Some(&admin),
        dash.id,
        &[],
        None,
        &[CrossFilterSelection {
            source_dashcard_id: Some(dc1.id),
            parameter_id: Some("p_region".into()),
            slug: Some("region".into()),
            column: Some("country".into()),
            value: json!("US"),
            exclude_source: true,
        }],
        false,
    )
    .expect("cross-filter exec");
    // Source card dc1 stays unfiltered (DE, FR, US -> 3 rows), target card dc3 filters to US only (150.0)
    assert_eq!(cf_exec.cards[0].dataset.as_ref().expect("ds0").row_count, 3);
    assert_eq!(
        cf_exec.cards[2].dataset.as_ref().expect("ds2").data.rows,
        vec![vec![json!("US"), json!(150.0)]]
    );
}

#[test]
fn yaml_catalog_export_import_idempotent_redaction_and_path_confinement() {
    use metabase_rs_core::{
        confine_catalog_path, export_catalog_to_yaml_dir, import_catalog_from_yaml_dir,
        AlertAttachmentFormat,
    };

    let src = Catalog::in_memory().expect("src catalog");
    let pg_cfg = PostgresConfig {
        host: "db.internal.example".into(),
        port: 5432,
        dbname: "analytics".into(),
        user: "bi_reader".into(),
        password: "TOP_SECRET_PG_PASSWORD_999!".into(),
        sslmode: Some("require".into()),
    };
    let pg_db = src
        .register_postgres_database("Prod Warehouse", &pg_cfg)
        .expect("pg db");
    let _sqlite_db = src
        .register_sqlite_database("Local Scratch", "/tmp/local.sqlite")
        .expect("sqlite db");

    let grp = src.create_group("Tenant Analysts").expect("grp");
    let parent_col = src
        .create_collection("Executive", Some("Top level"), Some("#112233"), None)
        .expect("parent col");
    let child_col = src
        .create_collection("Finance", Some("Sub"), Some("#445566"), Some(parent_col.id))
        .expect("child col");

    let model = src
        .create_card(
            &CreateCardInput {
                name: "Paid Orders Model".into(),
                description: Some("Base model".into()),
                collection_id: Some(parent_col.id),
                database_id: Some(pg_db.id),
                dataset_query: json!({
                    "database": pg_db.id,
                    "type": "query",
                    "query": {"source-table": "orders", "filter": ["=", ["field", "status"], "paid"]}
                }),
                display: "table".into(),
                visualization_settings: json!({}),
                is_model: true,
            },
            None,
        )
        .expect("model");

    let card = src
        .create_card(
            &CreateCardInput {
                name: "Paid Revenue KPI".into(),
                description: None,
                collection_id: Some(child_col.id),
                database_id: Some(pg_db.id),
                dataset_query: json!({
                    "database": pg_db.id,
                    "type": "query",
                    "query": {
                        "source-table": format!("card__{}", model.id),
                        "aggregation": [["sum", ["field", "revenue"]]]
                    }
                }),
                display: "scalar".into(),
                visualization_settings: json!({"currency": "USD"}),
                is_model: false,
            },
            None,
        )
        .expect("card");

    let dash = src
        .create_dashboard(
            &CreateDashboardInput {
                name: "CFO Overview".into(),
                description: Some("GitOps managed".into()),
                collection_id: Some(child_col.id),
                parameters: vec![json!({"id": "p_region", "slug": "region", "type": "category"})],
            },
            None,
        )
        .expect("dash");
    src.add_card_to_dashboard(
        dash.id,
        &AddDashcardInput {
            card_id: card.id,
            row: 0,
            col: 0,
            size_x: 6,
            size_y: 4,
            parameter_mappings: vec![ParameterMapping {
                parameter_id: "p_region".into(),
                card_id: Some(card.id),
                target: json!(["dimension", ["field", "country"]]),
            }],
            visualization_settings: json!({}),
        },
    )
    .expect("dc");

    src.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: pg_db.id,
        table_name: "orders".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: Some(vec!["id".into(), "revenue".into()]),
    })
    .expect("sandbox");

    src.create_alert(
        &CreateAlertInput {
            name: "Daily Revenue Pulse".into(),
            card_id: card.id,
            condition: AlertConditionType::Goal,
            goal_value: Some(1000.0),
            goal_comparison: GoalComparison::AboveOrEqual,
            channel_type: AlertChannelType::Webhook,
            channel_target: "https://hooks.example.com/notify?token=WEBHOOK_SECRET_ABC123".into(),
            enabled: true,
            cron_schedule: Some("0 9 * * 1-5".into()),
            attachment_format: Some(AlertAttachmentFormat::Csv),
            ..Default::default()
        },
        None,
    )
    .expect("alert");

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let export_dir = std::env::temp_dir().join(format!("metabase_rs_yaml_test_{nanos}"));
    let report = export_catalog_to_yaml_dir(&src, &export_dir).expect("export");
    assert_eq!(report.databases, 2);
    assert_eq!(report.collections, 2);
    assert_eq!(report.models, 1);
    assert_eq!(report.cards, 1);
    assert_eq!(report.dashboards, 1);
    assert_eq!(report.sandboxes, 1);
    assert_eq!(report.alerts, 1);

    // STRICT SECRET CHECK: NO database password or webhook token anywhere in exported YAML tree!
    for rel in &report.files_written {
        let content = std::fs::read_to_string(export_dir.join(rel)).expect("read yaml");
        assert!(
            !content.contains("TOP_SECRET_PG_PASSWORD_999!"),
            "DB password leaked in {rel}"
        );
        assert!(
            !content.contains("WEBHOOK_SECRET_ABC123"),
            "Webhook secret leaked in {rel}"
        );
    }

    // Strict path confinement blocks `../` and absolute paths
    assert!(matches!(
        confine_catalog_path(&export_dir, "../etc/passwd"),
        Err(QueryError::Forbidden(_))
    ));
    assert!(matches!(
        confine_catalog_path(&export_dir, "cards/../../escape.yaml"),
        Err(QueryError::Forbidden(_))
    ));
    assert!(matches!(
        confine_catalog_path(&export_dir, "/etc/passwd"),
        Err(QueryError::Forbidden(_))
    ));

    // Import into a fresh SQLite catalog with pre-existing dummy rows to force ID remapping!
    let dst = Catalog::in_memory().expect("dst");
    let _dummy_db = dst
        .register_sqlite_database("Dummy Preexisting", ":memory:")
        .expect("dummy");
    let _dummy_col = dst
        .create_collection("Dummy Preexisting Col", None, None, None)
        .expect("dummy col");

    let imp1 = import_catalog_from_yaml_dir(&dst, &export_dir).expect("import 1");
    assert_eq!(imp1.collections_created, 2);
    assert_eq!(imp1.models_created, 1);
    assert_eq!(imp1.cards_created, 1);
    assert_eq!(imp1.dashboards_created, 1);
    assert_eq!(imp1.sandboxes_upserted, 1);
    assert_eq!(imp1.alerts_created, 1);

    // Verify deterministic ID remapping for nested `card__<new_model_id>` and dashboard cards
    let imported_models = dst.list_models().expect("models");
    assert_eq!(imported_models.len(), 1);
    let imported_cards = dst.list_cards(None).expect("cards");
    let kpi_card = imported_cards
        .iter()
        .find(|c| c.name == "Paid Revenue KPI")
        .expect("kpi card");
    assert_eq!(
        kpi_card.dataset_query["query"]["source-table"],
        json!(format!("card__{}", imported_models[0].id))
    );
    let imported_dash = dst.list_dashboards().expect("dashes");
    assert_eq!(imported_dash.len(), 1);
    assert_eq!(imported_dash[0].dashcards.len(), 1);
    assert_eq!(imported_dash[0].dashcards[0].card_id, kpi_card.id);
    let imported_alerts = dst.list_alerts().expect("alerts");
    assert_eq!(imported_alerts.len(), 1);
    assert_eq!(imported_alerts[0].card_id, kpi_card.id);
    assert_eq!(
        imported_alerts[0].cron_schedule.as_deref(),
        Some("0 9 * * 1-5")
    );
    assert_eq!(
        imported_alerts[0].attachment_format,
        Some(AlertAttachmentFormat::Csv)
    );

    // IDEMPOTENT RE-IMPORT: 2nd import MUST produce ZERO duplicates!
    let imp2 = import_catalog_from_yaml_dir(&dst, &export_dir).expect("import 2");
    assert_eq!(imp2.collections_created, 0);
    assert_eq!(imp2.models_created, 0);
    assert_eq!(imp2.cards_created, 0);
    assert_eq!(imp2.dashboards_created, 0);
    assert_eq!(imp2.alerts_created, 0);
    assert_eq!(dst.list_collections().expect("cols").len(), 3); // 1 dummy + 2 imported
    assert_eq!(dst.list_cards(None).expect("cards").len(), 2);
    assert_eq!(dst.list_dashboards().expect("dashes").len(), 1);
    assert_eq!(dst.list_dashboards().expect("dashes")[0].dashcards.len(), 1);
    assert_eq!(dst.list_alerts().expect("alerts").len(), 1);
    assert_eq!(dst.list_table_sandboxes(None).expect("sbs").len(), 1);

    let _ = std::fs::remove_dir_all(&export_dir);
}

#[test]
fn scheduled_pulse_cron_anomaly_attachments_and_ssrf_guard() {
    use metabase_rs_core::{
        detect_series_anomaly, evaluate_alert_at, redact_webhook_url, validate_webhook_url,
        AlertAttachmentFormat, CronSchedule, WebhookSsrfPolicy,
    };
    use std::io::{Read, Write};
    use std::net::TcpListener;

    // 1. Deterministic UTC Cron Schedule
    let sched = CronSchedule::parse("*/15 9-17 * * 1-5").expect("parse cron");
    // 2025-01-06 09:15:00 UTC (Monday = 1) -> unix 1736154900
    let mon_0915 = 1_736_154_900i64;
    assert!(sched.matches_unix(mon_0915));
    assert!(!sched.matches_unix(mon_0915 + 60)); // 09:16
    assert!(sched.is_due(mon_0915, None));
    assert!(!sched.is_due(mon_0915, Some(mon_0915))); // No double-fire in same minute!
    assert_eq!(sched.next_fire_after(mon_0915), Some(mon_0915 + 900)); // 09:30

    // 2. Statistical Z-score Anomaly Detector
    let stable = vec![100.0, 102.0, 98.0, 101.0, 99.0, 100.5];
    let a_ok = detect_series_anomaly(&stable, 2.0).expect("ok");
    assert!(!a_ok.is_anomaly);
    let spike = vec![100.0, 102.0, 98.0, 101.0, 99.0, 260.0];
    let a_spike = detect_series_anomaly(&spike, 2.0).expect("spike");
    assert!(a_spike.is_anomaly);
    assert!(a_spike.z_score > 10.0);

    // 3. Strict SSRF Guard blocks loopback, RFC1918, cloud metadata, obfuscated IPs, credentials, CRLF
    let strict = WebhookSsrfPolicy::strict();
    for evil in [
        "http://127.0.0.1:8080/hook",
        "http://localhost/hook",
        "http://[::1]:8080/hook",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://10.0.0.1/internal",
        "http://172.16.0.5/internal",
        "http://192.168.1.10/admin",
        "http://0.0.0.0/hook",
        "http://2130706433/decimal-loopback",
        "http://0x7f000001/hex-loopback",
        "http://[::ffff:169.254.169.254]/mapped-imds",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "http://user:pass@hooks.example.com/hook",
        "http://hooks.example.com/hook\r\nX-Injected: true",
    ] {
        assert!(
            matches!(
                validate_webhook_url(evil, &strict),
                Err(QueryError::Forbidden(_))
            ),
            "SSRF guard failed to block {evil}"
        );
    }
    assert!(validate_webhook_url("https://hooks.example.com/metabase-alert", &strict).is_ok());

    // 4. Secret redaction in webhook URLs
    assert_eq!(
        redact_webhook_url("http://127.0.0.1:9000/hook?channel=ops&token=SECRET999&api_key=K123"),
        "http://127.0.0.1:9000/hook?channel=ops&token=[REDACTED]&api_key=[REDACTED]"
    );

    // 5. Real HTTP mock webhook delivery with CSV + XLSX attachments & secret redaction
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let handle = std::thread::spawn(move || {
        let mut received = Vec::new();
        for _ in 0..2 {
            let (mut s, _) = listener.accept().expect("accept");
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                match s.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let hdrs = String::from_utf8_lossy(&buf[..pos]);
                            let cl = hdrs
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    if k.eq_ignore_ascii_case("content-length") {
                                        v.trim().parse::<usize>().ok()
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or(0);
                            if buf.len() >= pos + 4 + cl {
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");
            received.push(String::from_utf8_lossy(&buf).into_owned());
        }
        received
    });

    let ds = DatasetResponse {
        data: DatasetData {
            rows: vec![
                vec![json!("2025-01-01"), json!(100.0)],
                vec![json!("2025-01-02"), json!(102.0)],
                vec![json!("2025-01-03"), json!(98.0)],
                vec![json!("2025-01-04"), json!(250.0)],
            ],
            cols: vec![
                DatasetColumn {
                    name: "day".into(),
                    display_name: "day".into(),
                    base_type: "type/Date".into(),
                    effective_type: "type/Date".into(),
                    source: "native".into(),
                },
                DatasetColumn {
                    name: "revenue".into(),
                    display_name: "revenue".into(),
                    base_type: "type/Float".into(),
                    effective_type: "type/Float".into(),
                    source: "native".into(),
                },
            ],
            native_form: NativeForm {
                query: "SELECT day, revenue FROM daily_rev".into(),
                params: vec![],
            },
        },
        row_count: 4,
        status: "completed".into(),
        running_time: 1,
    };

    let catalog = Catalog::in_memory().expect("cat");
    let db = catalog
        .register_sqlite_database("A", ":memory:")
        .expect("db");
    let card = catalog
        .create_card(
            &CreateCardInput {
                name: "Daily Revenue Series".into(),
                description: None,
                collection_id: None,
                database_id: Some(db.id),
                dataset_query: json!({"type": "query", "query": {"source-table": "daily_rev"}}),
                display: "line".into(),
                visualization_settings: json!({}),
                is_model: false,
            },
            None,
        )
        .expect("card");

    let csv_alert = catalog
        .create_alert(
            &CreateAlertInput {
                name: "Revenue Anomaly CSV".into(),
                card_id: card.id,
                condition: AlertConditionType::Anomaly,
                goal_value: Some(2.0),
                goal_comparison: GoalComparison::AboveOrEqual,
                channel_type: AlertChannelType::Webhook,
                channel_target: format!("http://127.0.0.1:{port}/hook?token=WEBHOOK_SECRET_999"),
                enabled: true,
                cron_schedule: Some("*/15 * * * *".into()),
                attachment_format: Some(AlertAttachmentFormat::Csv),
                ..Default::default()
            },
            None,
        )
        .expect("csv alert");
    let xlsx_alert = catalog
        .create_alert(
            &CreateAlertInput {
                name: "Revenue Anomaly XLSX".into(),
                card_id: card.id,
                condition: AlertConditionType::Anomaly,
                goal_value: Some(2.0),
                goal_comparison: GoalComparison::AboveOrEqual,
                channel_type: AlertChannelType::Webhook,
                channel_target: format!("http://127.0.0.1:{port}/hook?api_key=KEY_SECRET_888"),
                enabled: true,
                cron_schedule: Some("0 * * * *".into()),
                attachment_format: Some(AlertAttachmentFormat::Xlsx),
                ..Default::default()
            },
            None,
        )
        .expect("xlsx alert");

    let sink = HttpWebhookSink::default();
    let r1 = evaluate_alert_at(&csv_alert, &card.name, &ds, &sink, mon_0915).expect("eval csv");
    let r2 = evaluate_alert_at(&xlsx_alert, &card.name, &ds, &sink, mon_0915).expect("eval xlsx");
    assert!(r1.triggered && r1.delivered);
    assert!(r2.triggered && r2.delivered);
    let att1 = r1
        .notification
        .as_ref()
        .and_then(|n| n.attachment.as_ref())
        .expect("csv att");
    assert_eq!(att1.format, AlertAttachmentFormat::Csv);
    assert!(att1.content.contains("day,revenue\n"));
    let att2 = r2
        .notification
        .as_ref()
        .and_then(|n| n.attachment.as_ref())
        .expect("xlsx att");
    assert_eq!(att2.format, AlertAttachmentFormat::Xlsx);
    assert_eq!(att2.encoding, "base64");
    assert!(att2.content.starts_with("UEsDB")); // base64("PK\x03\x04")

    let payloads = handle.join().expect("join");
    assert_eq!(payloads.len(), 2);
    // Outbound JSON body MUST redact query tokens!
    let body1 = payloads[0].split("\r\n\r\n").nth(1).unwrap_or("");
    let body2 = payloads[1].split("\r\n\r\n").nth(1).unwrap_or("");
    assert!(!body1.contains("WEBHOOK_SECRET_999"));
    assert!(body1.contains("token=[REDACTED]"));
    assert!(!body2.contains("KEY_SECRET_888"));
    assert!(body2.contains("api_key=[REDACTED]"));
}

proptest! {
    #[test]
    fn prop_embed_jwt_roundtrip_tamper_and_locked_param_isolation(
        res_id in 1i64..100_000,
        is_dash in any::<bool>(),
        secret in "[a-zA-Z0-9_-]{8,32}",
        locked_val in "[a-zA-Z0-9_-]{1,24}",
        override_val in "[a-zA-Z0-9_-]{1,24}",
        unlocked_val in "[a-zA-Z0-9_-]{1,24}",
    ) {
        use metabase_rs_core::{
            resolve_embed_params, sign_embed_token, verify_embed_token, EmbedResource,
            EmbedTokenClaims,
        };
        let mut params = BTreeMap::new();
        params.insert("tenant_id".to_string(), json!(locked_val));
        let claims = EmbedTokenClaims {
            resource: if is_dash { EmbedResource::Dashboard(res_id) } else { EmbedResource::Card(res_id) },
            params: params.clone(),
            exp: 2_000_000_000,
            iat: Some(1_900_000_000),
            user_id: None,
        };
        let jwt = sign_embed_token(&claims, &secret).expect("sign");
        let ok = verify_embed_token(&jwt, &secret, 1_950_000_000).expect("verify");
        prop_assert_eq!(ok, claims);

        // Wrong secret always rejected
        let wrong_secret = format!("{secret}X");
        prop_assert!(matches!(
            verify_embed_token(&jwt, &wrong_secret, 1_950_000_000),
            Err(QueryError::Unauthorized(_))
        ));

        // Expired always rejected
        prop_assert!(matches!(
            verify_embed_token(&jwt, &secret, 2_000_000_000),
            Err(QueryError::Unauthorized(_))
        ));

        // Attempting to override locked param via query string is ALWAYS rejected
        let mut evil_qs = BTreeMap::new();
        evil_qs.insert("tenant_id".to_string(), override_val);
        prop_assert!(matches!(
            resolve_embed_params(&params, &evil_qs),
            Err(QueryError::Forbidden(_))
        ));

        // Unlocked query param merges cleanly and preserves locked value
        let mut safe_qs = BTreeMap::new();
        safe_qs.insert("status".to_string(), unlocked_val);
        let merged = resolve_embed_params(&params, &safe_qs).expect("merge");
        prop_assert_eq!(merged.get("tenant_id"), params.get("tenant_id"));
    }

    #[test]
    fn prop_yaml_roundtrip_arbitrary_nested_values(
        name in "[a-zA-Z0-9 _:-]{0,30}",
        sql in "SELECT [a-z_]{1,10} FROM [a-z_]{1,10} WHERE x = '[a-z0-9 ]{0,15}'",
        n in -10_000i64..10_000,
        flag in any::<bool>(),
        tags in proptest::collection::vec("[a-zA-Z0-9_#: -]{0,16}", 0..5),
    ) {
        use metabase_rs_core::{value_to_yaml, yaml_to_value};
        let doc = json!({
            "name": name,
            "sql": sql,
            "count": n,
            "enabled": flag,
            "empty_list": [],
            "empty_map": {},
            "null_field": null,
            "tags": tags,
            "mbql": ["and", ["=", ["field", "status"], "paid"], [">=", ["field", "amount"], n]],
        });
        let yaml = value_to_yaml(&doc);
        let parsed = yaml_to_value(&yaml).expect("parse yaml");
        prop_assert_eq!(parsed, doc);
    }

    #[test]
    fn prop_yaml_path_confinement_always_blocks_parent_traversal(
        seg in "[a-zA-Z0-9_-]{1,12}",
    ) {
        use metabase_rs_core::confine_catalog_path;
        let root = std::env::temp_dir();
        let traversal = format!("../{seg}.yaml");
        prop_assert!(matches!(
            confine_catalog_path(&root, &traversal),
            Err(QueryError::Forbidden(_))
        ));
        let nested_trav = format!("cards/../../{seg}.yaml");
        prop_assert!(matches!(
            confine_catalog_path(&root, &nested_trav),
            Err(QueryError::Forbidden(_))
        ));
    }

    #[test]
    fn prop_cron_and_ssrf_validators_never_panic(
        raw in ".{0,64}",
        oct3 in 0u8..=255,
        oct4 in 0u8..=255,
    ) {
        use metabase_rs_core::{validate_webhook_url, CronSchedule, WebhookSsrfPolicy};
        let _ = CronSchedule::parse(&raw);
        let _ = validate_webhook_url(&raw, &WebhookSsrfPolicy::strict());
        let imds = format!("http://169.254.{oct3}.{oct4}/meta");
        prop_assert!(matches!(
            validate_webhook_url(&imds, &WebhookSsrfPolicy::strict()),
            Err(QueryError::Forbidden(_))
        ));
        let rfc1918 = format!("http://10.0.{oct3}.{oct4}/internal");
        prop_assert!(matches!(
            validate_webhook_url(&rfc1918, &WebhookSsrfPolicy::strict()),
            Err(QueryError::Forbidden(_))
        ));
    }

    #[test]
    fn prop_explain_filter_parser_and_snippet_parser_never_panic(
        raw_filter in ".{0,80}",
        raw_tpl in ".{0,80}",
        col_ident in "[a-z][a-z0-9_]{1,14}",
        literal_val in "[a-zA-Z0-9_ '-]{0,20}",
    ) {
        use metabase_rs_core::{
            extract_filter_columns, format_sql_literal, parse_snippet_invocation,
            validate_persist_schema, SqlValue,
        };
        let _ = extract_filter_columns(&raw_filter, "orders", Some("o"));
        let _ = parse_snippet_invocation(&raw_tpl);
        let _ = validate_persist_schema(&raw_tpl);

        // Structured filter expression must deterministically extract the filtered column.
        let escaped = literal_val.replace('\'', "''");
        let pg_filter = format!("({col_ident} = '{escaped}'::text)");
        let cols = extract_filter_columns(&pg_filter, "orders", None);
        if !matches!(
            col_ident.as_str(),
            "and" | "or" | "not" | "is" | "in" | "as" | "to" | "on" | "by" | "all" | "any"
                | "null" | "true" | "false" | "text" | "date" | "int" | "real" | "bool" | "uuid"
                | "case" | "when" | "then" | "else" | "end" | "like" | "from" | "cast" | "some"
                | "int4" | "int8" | "json" | "jsonb" | "float" | "ilike" | "where" | "bigint"
                | "select" | "exists" | "bpchar" | "double" | "varchar" | "numeric"
                | "decimal" | "boolean" | "similar" | "between" | "integer" | "varying"
                | "interval" | "character" | "precision" | "timestamp" | "timestamptz"
        ) {
            prop_assert!(cols.contains(&col_ident));
        }

        // DDL literal formatting always escapes single quotes cleanly and never panics.
        let lit = format_sql_literal(&SqlValue::Text(literal_val.clone()), Dialect::Postgres)
            .expect("format text literal");
        prop_assert!(lit.starts_with('\'') && lit.ends_with('\''));
        let inner = &lit[1..lit.len() - 1];
        prop_assert_eq!(inner.replace("''", "'"), literal_val);
    }
}

#[test]
fn test_pass7_explain_advisor_model_persistence_snippets_lineage_and_perm_graph() {
    use metabase_rs_core::{
        build_lineage_graph, expand_sql_snippets_map, get_collection_permission_graph,
        inline_sql_literals_for_ddl, parse_postgres_explain_json, persist_model_sqlite,
        refresh_model_sqlite, update_collection_permission_graph, AddDashcardInput,
        AlertChannelType, AlertConditionType, CompiledSql, CreateAlertInput, CreateCardInput,
        CreateDashboardInput, CreateSnippetInput, GoalComparison, SqlValue, TableSandboxPolicy,
        UpdatePermissionGraphInput,
    };

    // 1. PostgreSQL JSON plan parsing + Seq Scan index advisor
    let pg_plan = json!([{
        "Plan": {
            "Node Type": "Hash Join",
            "Startup Cost": 12.5,
            "Total Cost": 485.25,
            "Plan Rows": 120,
            "Actual Rows": 118,
            "Actual Total Time": 4.21,
            "Plans": [
                {
                    "Node Type": "Seq Scan",
                    "Relation Name": "orders",
                    "Alias": "o",
                    "Startup Cost": 0.0,
                    "Total Cost": 420.0,
                    "Plan Rows": 120,
                    "Actual Rows": 118,
                    "Filter": "((o.status = 'paid'::text) AND (o.tenant_id = $1))",
                    "Rows Removed by Filter": 9882
                }
            ]
        },
        "Planning Time": 0.18,
        "Execution Time": 4.45
    }]);
    let summary = parse_postgres_explain_json(
        &pg_plan,
        "SELECT * FROM orders o WHERE o.status = 'paid'",
        true,
        true,
    )
    .expect("parse pg explain");
    assert!((summary.total_cost - 485.25).abs() < 1e-6);
    assert_eq!(summary.actual_time_ms, Some(4.45));
    assert_eq!(summary.seq_scans.len(), 1);
    assert_eq!(summary.index_recommendations.len(), 1);
    assert_eq!(summary.index_recommendations[0].table, "orders");
    assert_eq!(
        summary.index_recommendations[0].columns,
        vec!["status", "tenant_id"]
    );
    assert!(summary.index_recommendations[0]
        .create_index_sql
        .contains("CREATE INDEX"));

    // 2. DDL literal inlining SQLi safety
    let ddl_sql = inline_sql_literals_for_ddl(&CompiledSql {
        dialect: Dialect::Postgres,
        sql: r#"SELECT * FROM "orders" WHERE "note" = $1 AND "revenue" >= $2"#.into(),
        params: vec![
            SqlValue::Text("O'Reilly'; DROP TABLE orders; --".into()),
            SqlValue::Float(100.5),
        ],
    })
    .expect("inline ddl");
    assert!(ddl_sql.contains("'O''Reilly''; DROP TABLE orders; --'"));
    assert!(ddl_sql.contains("100.5"));

    // 3. SQL Snippets cycle guard + parameter scoping
    let mut snips = BTreeMap::new();
    snips.insert("Base".into(), "revenue >= {{min_amt}}".into());
    snips.insert("CycleA".into(), "{{snippet: CycleB}}".into());
    snips.insert("CycleB".into(), "{{snippet: CycleA}}".into());
    let scoped = expand_sql_snippets_map(
        "SELECT * FROM orders WHERE ({{snippet: Base | min_amt=q1_min}}) OR ({{snippet: Base | min_amt=q2_min}})",
        &snips,
    )
    .expect("scoped expand");
    assert_eq!(
        scoped,
        "SELECT * FROM orders WHERE (revenue >= {{q1_min}}) OR (revenue >= {{q2_min}})"
    );
    assert!(matches!(
        expand_sql_snippets_map("SELECT * FROM orders WHERE {{snippet: CycleA}}", &snips),
        Err(QueryError::InvalidNativeTemplate(_))
    ));

    // 4. Live SQLite model materialization + refresh + strict row/field sandboxing + lineage + permission graph
    let engine = SqliteEngine::in_memory().expect("sqlite");
    engine
        .execute_batch(
            "CREATE TABLE orders (id INTEGER PRIMARY KEY, tenant_id TEXT, status TEXT, amount REAL, secret_cost REAL);
             INSERT INTO orders VALUES
               (1, 'acme', 'paid', 200.0, 50.0),
               (2, 'acme', 'paid', 300.0, 70.0),
               (3, 'globex', 'paid', 800.0, 200.0);",
        )
        .expect("seed");

    let catalog = Catalog::in_memory().expect("cat");
    let db = catalog
        .register_sqlite_database("Pass7 DB", ":memory:")
        .expect("db");
    let _ = catalog
        .sync_sqlite_connection(db.id, engine.connection())
        .expect("sync");
    let admin = catalog
        .ensure_admin_user("admin@p7.local", "pw")
        .expect("admin");
    let grp_acme = catalog.create_group("Acme Team").expect("grp");
    let grp_other = catalog.create_group("Other Team").expect("grp2");
    let u_acme = catalog
        .create_user("acme@p7.local", "A", "U", "pw", false)
        .expect("ua");
    let u_other = catalog
        .create_user("other@p7.local", "O", "U", "pw", false)
        .expect("uo");
    catalog
        .add_user_to_group(u_acme.id, grp_acme.id)
        .expect("mem");
    catalog
        .add_user_to_group(u_other.id, grp_other.id)
        .expect("mem2");
    let u_acme = catalog.get_user(u_acme.id).expect("ua2");
    let u_other = catalog.get_user(u_other.id).expect("uo2");
    catalog
        .set_user_attribute(u_acme.id, "tenant_id", "acme")
        .expect("attr");
    catalog
        .set_table_permission(grp_acme.id, db.id, "orders", PermissionLevel::Read)
        .expect("perm");
    catalog
        .set_table_sandbox(&TableSandboxPolicy {
            group_id: grp_acme.id,
            database_id: db.id,
            table_name: "orders".into(),
            column_name: "tenant_id".into(),
            attribute_key: "tenant_id".into(),
            allowed_fields: Some(vec![
                "id".into(),
                "tenant_id".into(),
                "status".into(),
                "amount".into(),
            ]),
        })
        .expect("sb");

    // Hierarchical Collection Permission Graph
    let root_fin = catalog
        .create_collection("Finance", None, None, None)
        .expect("c1");
    let child_q4 = catalog
        .create_collection("Finance Q4", None, None, Some(root_fin.id))
        .expect("c2");
    let g0 = get_collection_permission_graph(&catalog).expect("graph0");
    let mut upd_groups = BTreeMap::new();
    let mut all_users_m = BTreeMap::new();
    all_users_m.insert(root_fin.id.to_string(), "none".into());
    let mut acme_m = BTreeMap::new();
    acme_m.insert(root_fin.id.to_string(), "read".into());
    upd_groups.insert("1".into(), all_users_m);
    upd_groups.insert(grp_acme.id.to_string(), acme_m);
    let g1 = update_collection_permission_graph(
        &catalog,
        &UpdatePermissionGraphInput {
            revision: g0.revision,
            groups: upd_groups.clone(),
        },
    )
    .expect("graph1");
    assert_eq!(g1.revision, g0.revision + 1);
    assert_eq!(
        g1.groups[&grp_acme.id.to_string()][&child_q4.id.to_string()],
        "read"
    );
    assert_eq!(
        g1.groups[&grp_other.id.to_string()][&child_q4.id.to_string()],
        "none"
    );
    // Stale revision must fail with Conflict
    assert!(matches!(
        update_collection_permission_graph(
            &catalog,
            &UpdatePermissionGraphInput {
                revision: g0.revision,
                groups: upd_groups,
            },
        ),
        Err(QueryError::Conflict(_))
    ));
    assert!(catalog
        .authorize_collection_access(Some(&u_acme), Some(child_q4.id), PermissionLevel::Read)
        .is_ok());
    assert!(matches!(
        catalog.authorize_collection_access(
            Some(&u_acme),
            Some(child_q4.id),
            PermissionLevel::Write
        ),
        Err(QueryError::Forbidden(_))
    ));
    assert!(matches!(
        catalog.authorize_collection_access(
            Some(&u_other),
            Some(child_q4.id),
            PermissionLevel::Read
        ),
        Err(QueryError::Forbidden(_))
    ));

    // Create Saved Model in Finance Q4 + Persist + Refresh + Verify Zero Sandbox Bypass
    let model = catalog
        .create_card(
            &CreateCardInput {
                name: "Paid Orders Model".into(),
                description: None,
                collection_id: Some(child_q4.id),
                database_id: Some(db.id),
                dataset_query: json!({
                    "database": db.id,
                    "type": "query",
                    "query": {
                        "source-table": "orders",
                        "filter": ["=", ["field", "status"], "paid"]
                    }
                }),
                display: "table".into(),
                visualization_settings: json!({}),
                is_model: true,
            },
            Some(admin.id),
        )
        .expect("model");
    let persisted = persist_model_sqlite(&catalog, &engine, model.id).expect("persist");
    assert_eq!(persisted.row_count, 3);

    // Downstream query routes to persisted table AND enforces tenant sandbox!
    let q_model = json!({
        "database": db.id,
        "type": "query",
        "query": {
            "source-table": format!("card__{}", model.id),
            "aggregation": [["sum", ["field", "amount"]]]
        }
    });
    let prep_acme = catalog
        .authorize_and_prepare_query(Some(&u_acme), db.id, &q_model, Dialect::Sqlite)
        .expect("prep acme");
    assert_eq!(prep_acme.used_persisted_models, vec![model.id]);
    assert!(prep_acme.compiled.sql.contains(&persisted.view_name));
    let ds_acme = engine
        .execute_compiled(&prep_acme.compiled)
        .expect("exec acme");
    assert_eq!(ds_acme.data.rows, vec![vec![json!(500.0)]]);

    // Disallowed field `secret_cost` blocked even on persisted model!
    let evil_q = json!({
        "database": db.id,
        "type": "query",
        "query": {
            "source-table": format!("card__{}", model.id),
            "fields": [["field", "secret_cost"]]
        }
    });
    assert!(matches!(
        catalog.authorize_and_prepare_query(Some(&u_acme), db.id, &evil_q, Dialect::Sqlite),
        Err(QueryError::Forbidden(_))
    ));

    // Insert new row + refresh persisted model -> picks up fresh row!
    engine
        .execute_batch("INSERT INTO orders VALUES (4, 'acme', 'paid', 150.0, 30.0);")
        .expect("insert");
    let refreshed = refresh_model_sqlite(&catalog, &engine, model.id).expect("refresh");
    assert_eq!(refreshed.row_count, 4);
    let ds_acme2 = engine
        .execute_compiled(&prep_acme.compiled)
        .expect("exec acme 2");
    assert_eq!(ds_acme2.data.rows, vec![vec![json!(650.0)]]);

    // Data Lineage & Column Impact Analysis
    let card = catalog
        .create_card(
            &CreateCardInput {
                name: "Revenue Card".into(),
                description: None,
                collection_id: Some(child_q4.id),
                database_id: Some(db.id),
                dataset_query: q_model,
                display: "scalar".into(),
                visualization_settings: json!({}),
                is_model: false,
            },
            Some(admin.id),
        )
        .expect("card");
    let dash = catalog
        .create_dashboard(
            &CreateDashboardInput {
                name: "Exec Board".into(),
                description: None,
                collection_id: Some(child_q4.id),
                parameters: vec![],
            },
            Some(admin.id),
        )
        .expect("dash");
    catalog
        .add_card_to_dashboard(
            dash.id,
            &AddDashcardInput {
                card_id: card.id,
                row: 0,
                col: 0,
                size_x: 6,
                size_y: 4,
                parameter_mappings: vec![],
                visualization_settings: json!({}),
            },
        )
        .expect("dc");
    let _alert = catalog
        .create_alert(
            &CreateAlertInput {
                name: "Revenue Alert".into(),
                card_id: card.id,
                condition: AlertConditionType::Rows,
                goal_value: None,
                goal_comparison: GoalComparison::AboveOrEqual,
                channel_type: AlertChannelType::Webhook,
                channel_target: "https://hooks.example.org/ops".into(),
                enabled: true,
                cron_schedule: None,
                attachment_format: None,
                ..Default::default()
            },
            Some(admin.id),
        )
        .expect("alert");
    let _snip = catalog
        .create_snippet(
            &CreateSnippetInput {
                name: "Paid Orders".into(),
                description: None,
                content: "status = 'paid'".into(),
                collection_id: Some(child_q4.id),
            },
            Some(admin.id),
        )
        .expect("snip");

    let lineage = build_lineage_graph(&catalog, Some(&admin)).expect("lineage");
    assert!(!lineage.has_cycles);
    let impact = lineage.query_impact("orders", Some("amount"), Some(db.id));
    assert_eq!(impact.impacted_models.len(), 1);
    assert_eq!(impact.impacted_cards.len(), 1);
    assert_eq!(impact.impacted_dashboards.len(), 1);
    assert_eq!(impact.impacted_alerts.len(), 1);
    assert_eq!(impact.total_impacted, 4);
}

#[test]
fn test_pass8_pii_masking_federation_nl_ask_and_revisions() {
    use metabase_rs_core::{
        ask_question_with_driver, execute_federated_query, ingest_csv_sqlite, mask_value_in_rust,
        parse_and_infer_csv, AskDatasetRequest, ColumnMaskingPolicy, CsvUploadLimits,
        FederatedJoinSpec, FederatedQueryRequest, FederatedSourceSpec, MaskingStrategy,
        RevertEntityInput, UpdateCardInput, UpdateDashboardInput,
    };

    let fact = SqliteEngine::in_memory().expect("fact");
    fact.execute_batch(
        r#"
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            name TEXT NOT NULL,
            email TEXT,
            card_num TEXT,
            plan TEXT NOT NULL,
            country TEXT NOT NULL
        );
        CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            region TEXT NOT NULL,
            amount REAL NOT NULL,
            total REAL NOT NULL,
            created_at TEXT NOT NULL
        );
        INSERT INTO users VALUES
            (1, 'acme', 'Alice', 'alice@acme.io', '4111-1111-1111-4242', 'enterprise', 'FR'),
            (2, 'globex', 'Bob', 'bob@globex.de', '5500-0000-0000-9999', 'enterprise', 'DE');
        INSERT INTO orders VALUES
            (10, 'acme', 'EMEA', 500.0, 520.0, '2025-03-10'),
            (11, 'globex', 'DACH', 900.0, 950.0, '2025-03-12');
        "#,
    )
    .expect("seed fact");

    let lookup = SqliteEngine::in_memory().expect("lookup");
    let csv = b"country_code,currency,quota\nFR,EUR,600\nDE,EUR,1000\n";
    let parsed =
        parse_and_infer_csv("country_quotas", csv, CsvUploadLimits::default()).expect("csv");
    ingest_csv_sqlite(lookup.connection(), &parsed, false).expect("ingest");

    let catalog = Catalog::in_memory().expect("cat");
    let db1 = catalog
        .register_sqlite_database("Fact", ":memory:")
        .expect("db1");
    let db2 = catalog
        .register_sqlite_database("Lookup", ":memory:")
        .expect("db2");
    catalog
        .sync_sqlite_connection(db1.id, fact.connection())
        .expect("sync1");
    catalog
        .sync_sqlite_connection(db2.id, lookup.connection())
        .expect("sync2");

    let admin = catalog
        .ensure_admin_user("adm@p8.test", "pw")
        .expect("admin");
    let grp = catalog.create_group("Masked Acme").expect("grp");
    let user = catalog
        .create_user("u@acme.test", "U", "A", "pw", false)
        .expect("user");
    catalog.add_user_to_group(user.id, grp.id).expect("mem");
    let user = catalog.get_user(user.id).expect("reload user");
    catalog
        .set_user_attribute(user.id, "tenant_id", "acme")
        .expect("attr");
    catalog
        .set_table_permission(grp.id, db1.id, "users", PermissionLevel::Read)
        .expect("p1");
    catalog
        .set_table_permission(grp.id, db1.id, "orders", PermissionLevel::Read)
        .expect("p2");
    catalog
        .set_table_permission(grp.id, db2.id, "country_quotas", PermissionLevel::Read)
        .expect("p3");
    catalog
        .set_table_sandbox(&TableSandboxPolicy {
            group_id: grp.id,
            database_id: db1.id,
            table_name: "users".into(),
            column_name: "tenant_id".into(),
            attribute_key: "tenant_id".into(),
            allowed_fields: None,
        })
        .expect("sb");
    catalog
        .set_column_masking_policy(&ColumnMaskingPolicy {
            group_id: grp.id,
            database_id: db1.id,
            table_name: "users".into(),
            column_name: "email".into(),
            strategy: MaskingStrategy::EmailMask,
            salt: None,
        })
        .expect("m1");
    catalog
        .set_column_masking_policy(&ColumnMaskingPolicy {
            group_id: grp.id,
            database_id: db1.id,
            table_name: "users".into(),
            column_name: "card_num".into(),
            strategy: MaskingStrategy::Last4,
            salt: None,
        })
        .expect("m2");

    // 1. Federated join with sandbox + masking
    let fed = execute_federated_query(
        &catalog,
        Some(&user),
        &FederatedQueryRequest {
            left: FederatedSourceSpec {
                database: db1.id,
                alias: Some("u".into()),
                query: json!({"database": db1.id, "type": "query", "query": {"source-table": "users", "fields": [["field", "name"], ["field", "email"], ["field", "card_num"], ["field", "country"]]}}),
            },
            right: FederatedSourceSpec {
                database: db2.id,
                alias: Some("q".into()),
                query: json!({"database": db2.id, "type": "query", "query": {"source-table": "country_quotas"}}),
            },
            join: FederatedJoinSpec {
                strategy: "inner-join".into(),
                left_column: "country".into(),
                right_column: "country_code".into(),
            },
            select: Some(vec!["u.name".into(), "u.email".into(), "u.card_num".into(), "q.currency".into()]),
            filter: None,
            aggregation: None,
            breakout: None,
            order_by: None,
            limit: None,
            max_rows_per_side: None,
        },
        &fact,
        &lookup,
    ).expect("fed");
    assert_eq!(
        fed.data.rows,
        vec![vec![
            json!("Alice"),
            json!("a***@acme.io"),
            json!("****4242"),
            json!("EUR")
        ]]
    );

    // 2. NL BI Question Compiler
    let ask = ask_question_with_driver(
        &catalog,
        Some(&admin),
        &AskDatasetRequest {
            database: db1.id,
            question: "top 5 regions by sum of amount in orders".into(),
            as_of: None,
            dry_run: false,
        },
        &fact,
    )
    .expect("ask");
    assert_eq!(
        ask.dataset.expect("ds").data.rows,
        vec![
            vec![json!("DACH"), json!(900.0)],
            vec![json!("EMEA"), json!(500.0)]
        ]
    );

    // 3. Card & Dashboard Revision History & Rollback
    let card = catalog
        .create_card(
            &CreateCardInput {
                name: "Top Regions v1".into(),
                description: None,
                collection_id: None,
                database_id: Some(db1.id),
                dataset_query: ask.plan.mbql,
                display: "bar".into(),
                visualization_settings: json!({}),
                is_model: false,
            },
            Some(admin.id),
        )
        .expect("card");
    let (_, r2) = catalog
        .update_card(
            card.id,
            &UpdateCardInput {
                name: Some("Top Regions v2".into()),
                ..Default::default()
            },
            Some(&admin),
        )
        .expect("upd");
    assert_eq!(r2.revision_number, 2);
    let (rev_card, r3) = catalog
        .revert_card(
            card.id,
            &RevertEntityInput {
                revision_number: Some(1),
                ..Default::default()
            },
            Some(&admin),
        )
        .expect("rev");
    assert_eq!(rev_card.name, "Top Regions v1");
    assert_eq!(r3.revision_number, 3);
    assert!(r3.is_reversion);

    let dash = catalog
        .create_dashboard(
            &CreateDashboardInput {
                name: "D1".into(),
                description: None,
                collection_id: None,
                parameters: vec![],
            },
            Some(admin.id),
        )
        .expect("dash");
    let _ = catalog
        .update_dashboard(
            dash.id,
            &UpdateDashboardInput {
                name: Some("D2".into()),
                ..Default::default()
            },
            Some(&admin),
        )
        .expect("dupd");
    let (rdash, _) = catalog
        .revert_dashboard(
            dash.id,
            &RevertEntityInput {
                revision_number: Some(1),
                ..Default::default()
            },
            Some(&admin),
        )
        .expect("drev");
    assert_eq!(rdash.name, "D1");
    assert_eq!(
        mask_value_in_rust(Some("test@x.io"), MaskingStrategy::EmailMask, None).as_deref(),
        Some("t***@x.io")
    );
}

proptest! {
    #[test]
    fn prop_nl_question_compiler_never_panics_on_arbitrary_input(q in ".*") {
        use metabase_rs_core::{translate_question_to_mbql, DatabaseMetadata, FieldMetadata, TableMetadata};
        let meta = DatabaseMetadata {
            id: 1,
            name: "Test".into(),
            engine: "sqlite".into(),
            tables: vec![TableMetadata {
                id: 1,
                db_id: 1,
                schema: Some("main".into()),
                name: "orders".into(),
                display_name: "Orders".into(),
                active: true,
                row_count: 10,
                fields: vec![
                    FieldMetadata {
                        id: 1, table_id: 1, name: "id".into(), display_name: "Id".into(),
                        database_type: "INTEGER".into(), base_type: "type/Integer".into(),
                        effective_type: "type/Integer".into(), semantic_type: Some("type/PK".into()),
                        fk_target_field_id: None, position: 0,
                    },
                    FieldMetadata {
                        id: 2, table_id: 1, name: "region".into(), display_name: "Region".into(),
                        database_type: "TEXT".into(), base_type: "type/Text".into(),
                        effective_type: "type/Text".into(), semantic_type: None,
                        fk_target_field_id: None, position: 1,
                    },
                    FieldMetadata {
                        id: 3, table_id: 1, name: "amount".into(), display_name: "Amount".into(),
                        database_type: "REAL".into(), base_type: "type/Float".into(),
                        effective_type: "type/Float".into(), semantic_type: None,
                        fk_target_field_id: None, position: 2,
                    },
                    FieldMetadata {
                        id: 4, table_id: 1, name: "created_at".into(), display_name: "Created At".into(),
                        database_type: "TEXT".into(), base_type: "type/Date".into(),
                        effective_type: "type/Date".into(), semantic_type: None,
                        fk_target_field_id: None, position: 3,
                    },
                ],
            }],
        };
        if let Ok(plan) = translate_question_to_mbql(&q, &meta, Some("2025-03-25")) {
            // Whenever translation succeeds, compiled Postgres & SQLite SQL must compile cleanly!
            let pg = compile_mbql(&plan.mbql, Dialect::Postgres);
            let sq = compile_mbql(&plan.mbql, Dialect::Sqlite);
            prop_assert!(pg.is_ok(), "PG compile failed for {:?}: {:?}", plan.mbql, pg);
            prop_assert!(sq.is_ok(), "SQLite compile failed for {:?}: {:?}", plan.mbql, sq);
        }
    }

    #[test]
    fn prop_pii_masking_never_panics_and_never_leaks_raw_email_local_part(
        local in "[a-zA-Z0-9]{4,16}",
        domain in "[a-z]{3,10}\\.[a-z]{2,4}",
        salt in "[a-z0-9]{0,8}",
    ) {
        use metabase_rs_core::{compile_masked_column_expr, mask_value_in_rust, MaskingStrategy};
        let email = format!("{local}@{domain}");
        let masked_email = mask_value_in_rust(Some(&email), MaskingStrategy::EmailMask, None).unwrap_or_default();
        prop_assert!(masked_email.contains("***@"));
        let expected_suffix = format!("@{domain}");
        prop_assert!(masked_email.ends_with(&expected_suffix));
        prop_assert_ne!(&masked_email, &email);

        let masked_l4 = mask_value_in_rust(Some(&email), MaskingStrategy::Last4, None).unwrap_or_default();
        prop_assert!(masked_l4.starts_with("****"));

        let hashed = mask_value_in_rust(Some(&email), MaskingStrategy::Sha256Hash, Some(&salt)).unwrap_or_default();
        prop_assert_eq!(hashed.len(), 64);

        let redacted = mask_value_in_rust(Some(&email), MaskingStrategy::RedactNull, None);
        prop_assert!(redacted.is_none());

        for dialect in [Dialect::Postgres, Dialect::Sqlite, Dialect::Mysql] {
            for strat in [
                MaskingStrategy::EmailMask,
                MaskingStrategy::Last4,
                MaskingStrategy::Sha256Hash,
                MaskingStrategy::RedactNull,
            ] {
                let mut params = Vec::new();
                let sql = compile_masked_column_expr("\"email\"", strat, Some(&salt), dialect, &mut params, 0);
                prop_assert!(!sql.is_empty());
            }
        }
    }

    #[test]
    fn prop_revision_diff_is_deterministic(a in "[a-zA-Z0-9 ]{1,24}", b in "[a-zA-Z0-9 ]{1,24}") {
        use metabase_rs_core::diff_card_snapshots;
        let s1 = json!({"name": a, "display": "table", "database_id": 1, "dataset_query": {}, "description": null, "collection_id": null, "visualization_settings": {}, "is_model": false});
        let s2 = json!({"name": b, "display": "bar", "database_id": 1, "dataset_query": {}, "description": null, "collection_id": null, "visualization_settings": {}, "is_model": false});
        let r1 = diff_card_snapshots(&s1, &s2);
        let r2 = diff_card_snapshots(&s1, &s2);
        prop_assert_eq!(r1.clone(), r2);
        prop_assert!(r1.0.contains(&"display".to_string()));
    }

    #[test]
    fn prop_semantic_definitions_adversarial_never_panic(
        name in "[\\PC]{0,64}",
        op in "[a-zA-Z0-9_+=<>!-]{0,16}",
        val in "[\\PC]{0,32}",
    ) {
        use metabase_rs_core::{
            validate_and_normalize_metric_definition, validate_and_normalize_segment_definition,
        };
        let seg_def = json!({"filter": [op, ["field", "status"], val]});
        let _ = validate_and_normalize_segment_definition(&seg_def);
        let met_def = json!({"aggregation": [op, ["field", name]]});
        let _ = validate_and_normalize_metric_definition(&met_def);
    }

    #[test]
    fn prop_ndjson_export_always_valid_single_line_and_formula_safe(
        prefix in prop::sample::select(vec!["=", "+", "-", "@", "\t", "\r", "ok_"]),
        body in "[a-zA-Z0-9 ,\"\\n\\r\\t]{0,32}",
        num in -10000i64..10000i64,
    ) {
        use metabase_rs_core::{
            dataset_to_ndjson_with_options, DatasetColumn, DatasetData, DatasetResponse, NativeForm,
            NdjsonExportOptions,
        };
        let cell_str = format!("{prefix}{body}");
        let ds = DatasetResponse {
            data: DatasetData {
                rows: vec![vec![json!(num), json!(cell_str.clone())]],
                cols: vec![
                    DatasetColumn {
                        name: "id".into(),
                        display_name: "id".into(),
                        base_type: "type/Integer".into(),
                        effective_type: "type/Integer".into(),
                        source: "native".into(),
                    },
                    DatasetColumn {
                        name: "note".into(),
                        display_name: "note".into(),
                        base_type: "type/Text".into(),
                        effective_type: "type/Text".into(),
                        source: "native".into(),
                    },
                ],
                native_form: NativeForm { query: "SELECT 1".into(), params: vec![] },
            },
            row_count: 1,
            status: "completed".into(),
            running_time: 0,
        };
        let (ndjson, stats) = dataset_to_ndjson_with_options(
            &ds,
            NdjsonExportOptions {
                neutralize_formulas: true,
                include_schema_header: true,
                ..Default::default()
            },
        )
        .expect("ndjson");
        prop_assert_eq!(stats.rows_emitted, 1);
        let lines: Vec<&str> = ndjson.lines().collect();
        prop_assert_eq!(lines.len(), 2);
        let row_val: Value = serde_json::from_str(lines[1]).expect("valid single-line JSON");
        let note_out = row_val["note"].as_str().expect("string note");
        if prefix != "ok_" {
            prop_assert!(note_out.starts_with('\''), "expected formula prefix neutralized: {note_out}");
        } else {
            prop_assert_eq!(note_out, cell_str);
        }
    }
}

#[test]
fn test_pass10_semantic_metrics_policy_simulator_ndjson_and_health_unit() {
    use metabase_rs_core::{
        ask_question_with_driver, compile_mbql_all_dialects, dataset_to_ndjson_with_options,
        simulate_policy_access, AskDatasetRequest, Catalog, ColumnMaskingPolicy, CreateMetricInput,
        CreateSegmentInput, Dialect, MaskingStrategy, NdjsonExportOptions, PermissionLevel,
        PolicySimulationRequest, QueryError, SqliteEngine, TableSandboxPolicy,
    };

    let engine = SqliteEngine::in_memory().expect("sqlite");
    engine
        .execute_batch(
            "CREATE TABLE orders (id INTEGER PRIMARY KEY, tenant_id TEXT, status TEXT, revenue REAL, cost REAL, note TEXT);
             INSERT INTO orders VALUES
                (1, 'acme', 'paid', 400.0, 120.0, '=CMD|calc'),
                (2, 'acme', 'refunded', 100.0, 30.0, 'refund'),
                (3, 'globex', 'paid', 800.0, 240.0, 'ok');",
        )
        .expect("seed");
    let cat = Catalog::in_memory().expect("cat");
    let db = cat
        .register_sqlite_database("UnitP10", ":memory:")
        .expect("db");
    cat.sync_sqlite_connection(db.id, engine.connection())
        .expect("sync");

    let seg = cat
        .create_segment(
            &CreateSegmentInput {
                name: "Paid Orders".into(),
                description: None,
                database_id: Some(db.id),
                table_name: Some("orders".into()),
                table_id: None,
                definition: json!({"filter": ["=", ["field", "status"], "paid"]}),
            },
            None,
        )
        .expect("seg");
    let met = cat
        .create_metric(
            &CreateMetricInput {
                name: "Net ARR".into(),
                description: None,
                database_id: Some(db.id),
                table_name: Some("orders".into()),
                table_id: None,
                definition: json!({
                    "aggregation": [
                        "-",
                        ["sum-where", ["field", "revenue"], ["=", ["field", "status"], "paid"]],
                        ["sum-where", ["field", "revenue"], ["=", ["field", "status"], "refunded"]]
                    ]
                }),
            },
            None,
        )
        .expect("met");

    let q = json!({
        "database": db.id,
        "type": "query",
        "query": {"source-table": "orders", "filter": ["segment", seg.id], "aggregation": [["metric", met.id]]}
    });
    let exp = cat
        .expand_semantics_for_database(db.id, &q, &std::collections::BTreeMap::new())
        .expect("expand");
    let bundle = compile_mbql_all_dialects(&exp.query).expect("bundle");
    assert!(bundle.get(Dialect::Postgres).is_some());
    assert!(bundle.get(Dialect::Sqlite).is_some());
    assert!(bundle.get(Dialect::Mysql).is_some());

    // NL Ask with governed metric
    let ask = ask_question_with_driver(
        &cat,
        None,
        &AskDatasetRequest {
            database: db.id,
            question: "Net ARR by tenant_id".into(),
            as_of: None,
            dry_run: false,
        },
        &engine,
    )
    .expect("ask");
    let ds = ask.dataset.expect("ds");
    assert_eq!(ds.row_count, 2);
    assert_eq!(ds.data.rows[0], vec![json!("acme"), json!(300.0)]);
    assert_eq!(ds.data.rows[1], vec![json!("globex"), json!(800.0)]);

    // Policy simulator + masking + sandbox
    let grp = cat.create_group("Acme").expect("grp");
    let u = cat
        .create_user("u@acme.io", "U", "U", "pw", false)
        .expect("u");
    cat.add_user_to_group(u.id, grp.id).expect("grp add");
    let u = cat.get_user(u.id).expect("reload u");
    cat.set_user_attribute(u.id, "tenant_id", "acme")
        .expect("attr");
    cat.set_table_permission(grp.id, db.id, "orders", PermissionLevel::Read)
        .expect("perm");
    cat.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db.id,
        table_name: "orders".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: None,
    })
    .expect("sb");
    cat.set_column_masking_policy(&ColumnMaskingPolicy {
        group_id: grp.id,
        database_id: db.id,
        table_name: "orders".into(),
        column_name: "note".into(),
        strategy: MaskingStrategy::RedactNull,
        salt: None,
    })
    .expect("mask");

    let sim = simulate_policy_access(
        &cat,
        &PolicySimulationRequest {
            user_id: Some(u.id),
            database_id: Some(db.id),
            table_name: Some("orders".into()),
            ..Default::default()
        },
    )
    .expect("sim");
    assert!(sim.allowed);
    assert_eq!(sim.injected_sandboxes.len(), 1);
    assert_eq!(sim.active_masks.len(), 1);

    // Bounded NDJSON export cap -> 413 PayloadTooLarge
    let err = dataset_to_ndjson_with_options(
        &ds,
        NdjsonExportOptions {
            max_bytes: 10,
            ..Default::default()
        },
    );
    assert!(matches!(err, Err(QueryError::PayloadTooLarge(_))));
}

// =============================================================================
// Pass 11: Anomaly & Alert Rules Engine, Full SQL/Semantic Lineage, ClickHouse
// =============================================================================

#[test]
fn pass11_alerts_threshold_between_and_goal_crossing() {
    use metabase_rs_core::{
        evaluate_alert_at, AlertChannelType, AlertConditionType, CreateAlertInput, CreateCardInput,
        GoalComparison, RecordingSink,
    };

    let engine = SqliteEngine::in_memory().expect("sqlite");
    engine
        .execute_batch(
            "CREATE TABLE kpi_ts (day TEXT, val REAL);
             INSERT INTO kpi_ts VALUES ('2025-01-01', 85.0), ('2025-01-02', 95.0), ('2025-01-03', 112.0);",
        )
        .expect("seed");
    let cat = Catalog::in_memory().expect("cat");
    let db = cat.register_sqlite_database("P11", ":memory:").expect("db");
    cat.sync_sqlite_connection(db.id, engine.connection())
        .expect("sync");

    let card = cat
        .create_card(
            &CreateCardInput {
                name: "Daily KPI".into(),
                description: None,
                database_id: Some(db.id),
                collection_id: None,
                dataset_query: json!({
                    "database": db.id,
                    "type": "query",
                    "query": {
                        "source-table": "kpi_ts",
                        "fields": [["field", "day"], ["field", "val"]],
                        "order-by": [["asc", ["field", "day"]]]
                    }
                }),
                display: "line".into(),
                visualization_settings: json!({}),
                is_model: false,
            },
            None,
        )
        .expect("card");

    // 1. Threshold `between` alert [80, 90] triggers on first row (85.0)
    let a_between = cat
        .create_alert(
            &CreateAlertInput {
                name: "Band Alert".into(),
                card_id: card.id,
                condition: AlertConditionType::Goal,
                goal_value: Some(80.0),
                goal_upper_value: Some(90.0),
                goal_comparison: GoalComparison::Between,
                channel_type: AlertChannelType::Webhook,
                channel_target: "mock://band".into(),
                ..Default::default()
            },
            None,
        )
        .expect("between alert");

    // Invalid between bounds (lower > upper) must be rejected
    assert!(cat
        .create_alert(
            &CreateAlertInput {
                name: "Bad Band".into(),
                card_id: card.id,
                condition: AlertConditionType::Goal,
                goal_value: Some(100.0),
                goal_upper_value: Some(50.0),
                goal_comparison: GoalComparison::Between,
                channel_type: AlertChannelType::Webhook,
                channel_target: "mock://bad".into(),
                ..Default::default()
            },
            None,
        )
        .is_err());

    let ds = engine
        .execute_dataset_request(&card.dataset_query)
        .expect("exec");
    let sink = RecordingSink::new();
    let res = evaluate_alert_at(&a_between, &card.name, &ds, &sink, 1_700_000_000).expect("eval");
    assert!(res.triggered && res.delivered && !res.suppressed_by_cooldown);
    assert!(res.trace.as_ref().is_some_and(|t| t.condition_matched));

    // 2. Goal-line crossing alert: series [85, 95, 112] crosses 100 upward (95 -> 112)
    let a_cross = cat
        .create_alert(
            &CreateAlertInput {
                name: "Goal Crossing 100".into(),
                card_id: card.id,
                condition: AlertConditionType::GoalCrossing,
                goal_value: Some(100.0),
                goal_comparison: GoalComparison::Above,
                channel_type: AlertChannelType::Webhook,
                channel_target: "mock://cross".into(),
                ..Default::default()
            },
            None,
        )
        .expect("cross alert");
    let cross_res =
        evaluate_alert_at(&a_cross, &card.name, &ds, &sink, 1_700_000_100).expect("cross eval");
    assert!(cross_res.triggered && cross_res.reason.contains("goal line crossed"));

    // Remaining above 100 ([105, 110, 115]) must NOT re-trigger goal crossing
    engine
        .execute_batch("UPDATE kpi_ts SET val = val + 30.0;")
        .expect("shift");
    let ds_above = engine
        .execute_dataset_request(&card.dataset_query)
        .expect("exec2");
    let no_cross =
        evaluate_alert_at(&a_cross, &card.name, &ds_above, &sink, 1_700_000_200).expect("no cross");
    assert!(!no_cross.triggered && !no_cross.delivered);
}

#[test]
fn pass11_alerts_rolling_zscore_iqr_grouped_cooldown_and_pii() {
    use metabase_rs_core::{
        detect_iqr_anomaly, detect_rolling_zscore_anomaly, evaluate_alert_at,
        AlertAttachmentFormat, AlertChannelType, AlertConditionType, AnomalyMethod,
        CreateAlertInput, CreateCardInput, RecordingSink,
    };

    // Rolling window ignores old spike at index 0
    let s = [900.0, 100.0, 102.0, 98.0, 101.0, 260.0];
    let z_roll = detect_rolling_zscore_anomaly(&s, Some(4), 3.0).expect("rolling z");
    assert!(z_roll.is_anomaly && z_roll.z_score > 50.0);

    let iqr = detect_iqr_anomaly(&s, Some(4), 1.5).expect("iqr");
    assert!(iqr.is_anomaly && iqr.direction == "high");

    let engine = SqliteEngine::in_memory().expect("sqlite");
    engine
        .execute_batch(
            "CREATE TABLE region_metrics (region TEXT, day TEXT, email TEXT, phone TEXT, note TEXT, revenue REAL);
             INSERT INTO region_metrics VALUES
               ('EU', '2025-01-01', 'alice@acme.io', '555-123-4567', 'contact bob@acme.io', 100.0),
               ('EU', '2025-01-02', 'alice@acme.io', '555-123-4567', 'normal', 101.0),
               ('EU', '2025-01-03', 'alice@acme.io', '555-123-4567', 'normal', 99.0),
               ('EU', '2025-01-04', 'alice@acme.io', '555-123-4567', 'normal', 100.5),
               ('EU', '2025-01-05', 'alice@acme.io', '555-123-4567', 'normal', 100.2),
               ('US', '2025-01-01', 'carol@globex.de', '555-999-8888', 'ssn 123-45-6789', 50.0),
               ('US', '2025-01-02', 'carol@globex.de', '555-999-8888', 'ok', 52.0),
               ('US', '2025-01-03', 'carol@globex.de', '555-999-8888', 'ok', 49.0),
               ('US', '2025-01-04', 'carol@globex.de', '555-999-8888', 'ok', 51.0),
               ('US', '2025-01-05', 'carol@globex.de', '555-999-8888', 'spike', 420.0);",
        )
        .expect("seed");
    let cat = Catalog::in_memory().expect("cat");
    let db = cat
        .register_sqlite_database("P11G", ":memory:")
        .expect("db");
    cat.sync_sqlite_connection(db.id, engine.connection())
        .expect("sync");

    let card = cat
        .create_card(
            &CreateCardInput {
                name: "Regional Revenue".into(),
                description: None,
                database_id: Some(db.id),
                collection_id: None,
                dataset_query: json!({
                    "database": db.id,
                    "type": "query",
                    "query": {
                        "source-table": "region_metrics",
                        "fields": [
                            ["field", "region"],
                            ["field", "day"],
                            ["field", "email"],
                            ["field", "phone"],
                            ["field", "note"],
                            ["field", "revenue"]
                        ],
                        "order-by": [["asc", ["field", "region"]], ["asc", ["field", "day"]]]
                    }
                }),
                display: "table".into(),
                visualization_settings: json!({}),
                is_model: false,
            },
            None,
        )
        .expect("card");

    let alert = cat
        .create_alert(
            &CreateAlertInput {
                name: "Regional IQR Spike".into(),
                card_id: card.id,
                condition: AlertConditionType::Anomaly,
                goal_value: Some(1.5),
                anomaly_method: Some(AnomalyMethod::Iqr),
                rolling_window: Some(4),
                cooldown_secs: Some(3600),
                group_by_column: Some("region".into()),
                metric_column: Some("revenue".into()),
                channel_type: AlertChannelType::Webhook,
                channel_target: "https://hooks.example.org/p11?token=TOP_SECRET_123".into(),
                attachment_format: Some(AlertAttachmentFormat::Csv),
                ..Default::default()
            },
            None,
        )
        .expect("alert");

    let ds = engine
        .execute_dataset_request(&card.dataset_query)
        .expect("exec");
    let sink = RecordingSink::new();
    let r1 = evaluate_alert_at(&alert, &card.name, &ds, &sink, 1_700_000_000).expect("eval1");
    assert!(r1.triggered && r1.delivered && !r1.suppressed_by_cooldown);
    let notif = r1.notification.as_ref().expect("notif");
    let serialized = serde_json::to_string(notif).expect("json");
    assert!(!serialized.contains("alice@acme.io"));
    assert!(!serialized.contains("bob@acme.io"));
    assert!(!serialized.contains("carol@globex.de"));
    assert!(!serialized.contains("555-123-4567"));
    assert!(!serialized.contains("123-45-6789"));
    assert!(!serialized.contains("TOP_SECRET_123"));
    assert!(notif.pii_fields_redacted.contains(&"email".to_string()));
    assert!(notif.pii_fields_redacted.contains(&"phone".to_string()));
    let trace = r1.trace.as_ref().expect("trace");
    assert_eq!(trace.groups_evaluated.len(), 2);
    assert!(!trace.groups_evaluated[0].triggered); // EU normal
    assert!(trace.groups_evaluated[1].triggered); // US spike

    // Cooldown suppression: mark triggered at t0, evaluate at t0 + 1200 (< 3600)
    cat.mark_alert_triggered_at(alert.id, 1_700_000_000)
        .expect("mark");
    let reloaded = cat.get_alert(alert.id).expect("reload");
    let r2 = evaluate_alert_at(&reloaded, &card.name, &ds, &sink, 1_700_001_200).expect("eval2");
    assert!(!r2.triggered && !r2.delivered && r2.suppressed_by_cooldown);
    assert_eq!(
        r2.trace.as_ref().and_then(|t| t.cooldown_remaining_secs),
        Some(2400)
    );
    assert_eq!(sink.recorded().len(), 1);

    // After cooldown expires (t0 + 3600), fires again
    let r3 = evaluate_alert_at(&reloaded, &card.name, &ds, &sink, 1_700_003_600).expect("eval3");
    assert!(r3.triggered && r3.delivered && !r3.suppressed_by_cooldown);
    assert_eq!(sink.recorded().len(), 2);
}

#[test]
fn pass11_lineage_segments_metrics_models_dashboards_alerts_and_cycles() {
    use metabase_rs_core::{
        build_lineage_graph, AddDashcardInput, AlertChannelType, AlertConditionType,
        CreateAlertInput, CreateCardInput, CreateDashboardInput, CreateMetricInput,
        CreateSegmentInput,
    };

    let engine = SqliteEngine::in_memory().expect("sqlite");
    engine
        .execute_batch(
            "CREATE TABLE orders (id INTEGER PRIMARY KEY, status TEXT, net_amount REAL, region TEXT);",
        )
        .expect("seed");
    let cat = Catalog::in_memory().expect("cat");
    let db = cat
        .register_sqlite_database("LinDB", ":memory:")
        .expect("db");
    cat.sync_sqlite_connection(db.id, engine.connection())
        .expect("sync");

    let seg = cat
        .create_segment(
            &CreateSegmentInput {
                name: "Paid Orders".into(),
                description: None,
                database_id: Some(db.id),
                table_name: Some("orders".into()),
                table_id: None,
                definition: json!({"filter": ["=", ["field", "status"], "paid"]}),
            },
            None,
        )
        .expect("seg");

    let met = cat
        .create_metric(
            &CreateMetricInput {
                name: "Net Revenue".into(),
                description: None,
                database_id: Some(db.id),
                table_name: Some("orders".into()),
                table_id: None,
                definition: json!({
                    "aggregation": ["sum", ["field", "net_amount"]],
                    "filter": ["segment", seg.id]
                }),
            },
            None,
        )
        .expect("met");

    let model = cat
        .create_card(
            &CreateCardInput {
                name: "Regional Net Model".into(),
                description: None,
                database_id: Some(db.id),
                collection_id: None,
                dataset_query: json!({
                    "database": db.id,
                    "type": "query",
                    "query": {
                        "source-table": "orders",
                        "aggregation": [["metric", met.id]],
                        "breakout": [["field", "region"]]
                    }
                }),
                display: "table".into(),
                visualization_settings: json!({}),
                is_model: true,
            },
            None,
        )
        .expect("model");

    let card_dep = cat
        .create_card(
            &CreateCardInput {
                name: "Exec Net Card".into(),
                description: None,
                database_id: Some(db.id),
                collection_id: None,
                dataset_query: json!({
                    "database": db.id,
                    "type": "query",
                    "query": {
                        "source-table": format!("card__{}", model.id),
                        "fields": [["field", "region"]]
                    }
                }),
                display: "bar".into(),
                visualization_settings: json!({}),
                is_model: false,
            },
            None,
        )
        .expect("card_dep");

    let card_unrelated = cat
        .create_card(
            &CreateCardInput {
                name: "Region Count Only".into(),
                description: None,
                database_id: Some(db.id),
                collection_id: None,
                dataset_query: json!({
                    "database": db.id,
                    "type": "query",
                    "query": {
                        "source-table": "orders",
                        "aggregation": [["count"]],
                        "breakout": [["field", "region"]]
                    }
                }),
                display: "bar".into(),
                visualization_settings: json!({}),
                is_model: false,
            },
            None,
        )
        .expect("card_unrelated");

    let dash = cat
        .create_dashboard(
            &CreateDashboardInput {
                name: "CFO Revenue Board".into(),
                description: None,
                collection_id: None,
                parameters: vec![],
            },
            None,
        )
        .expect("dash");
    cat.add_card_to_dashboard(
        dash.id,
        &AddDashcardInput {
            card_id: card_dep.id,
            row: 0,
            col: 0,
            size_x: 6,
            size_y: 4,
            parameter_mappings: vec![],
            visualization_settings: json!({}),
        },
    )
    .expect("dc");

    let alert = cat
        .create_alert(
            &CreateAlertInput {
                name: "Net Revenue Drop".into(),
                card_id: card_dep.id,
                condition: AlertConditionType::Rows,
                channel_type: AlertChannelType::Webhook,
                channel_target: "mock://cfo".into(),
                ..Default::default()
            },
            None,
        )
        .expect("alert");

    let g = build_lineage_graph(&cat, None).expect("graph");
    assert_eq!(g.summary.segments, 1);
    assert_eq!(g.summary.metrics, 1);
    assert!(!g.has_cycles);

    // Dropping `orders.net_amount` impacts metric -> model -> card_dep -> dashboard + alert,
    // and MUST NOT impact `card_unrelated`!
    let tbl_report = g.inspect_table("orders", Some("net_amount"), Some(db.id));
    assert!(tbl_report.columns.contains(&"net_amount".to_string()));
    assert_eq!(tbl_report.impact.impacted_metrics.len(), 1);
    assert_eq!(tbl_report.impact.impacted_models.len(), 1);
    assert_eq!(tbl_report.impact.impacted_cards.len(), 1);
    assert_eq!(
        tbl_report.impact.impacted_cards[0].entity_id,
        Some(card_dep.id)
    );
    assert_ne!(
        tbl_report.impact.impacted_cards[0].entity_id,
        Some(card_unrelated.id)
    );
    assert_eq!(tbl_report.impact.impacted_dashboards.len(), 1);
    assert_eq!(tbl_report.impact.impacted_alerts.len(), 1);
    assert_eq!(
        tbl_report.impact.impacted_alerts[0].entity_id,
        Some(alert.id)
    );

    // Bidirectional card inspection
    let card_rep = g.inspect_card(card_dep.id).expect("card report");
    assert_eq!(card_rep.upstream_tables.len(), 1);
    assert_eq!(card_rep.upstream_segments.len(), 1);
    assert_eq!(card_rep.upstream_metrics.len(), 1);
    assert_eq!(card_rep.upstream_models.len(), 1);
    assert_eq!(card_rep.downstream_dashboards.len(), 1);
    assert_eq!(card_rep.downstream_alerts.len(), 1);
    assert!(card_rep
        .upstream_columns
        .get("orders")
        .is_some_and(|cols| cols.contains(&"net_amount".to_string())));
}

#[test]
fn pass11_clickhouse_dialect_full_compiler_ctes_sandboxes_and_escaping() {
    use metabase_rs_core::{
        compile_mbql_all_dialects, compile_mbql_with_ctes_and_masks, ActiveColumnMask,
        ActiveSandbox, MaskingStrategy, ModelCte, ModelCteSource,
    };

    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "events`prod",
            "filter": ["and",
                ["=", ["field", "tenant_id"], "acme"],
                [">=", ["field", "amount"], 42.5],
                ["=", ["field", "retries"], 3],
                ["=", ["field", "is_paid"], true]
            ],
            "breakout": [
                ["field", "ts", {"temporal-unit": "month"}],
                ["field", "ts", {"temporal-unit": "week"}],
                ["field", "ts", {"temporal-unit": "day"}],
                ["field", "ts", {"temporal-unit": "hour"}]
            ],
            "aggregation": [
                ["distinct", ["field", "user_id"]],
                ["median", ["field", "amount"]],
                ["percentile", ["field", "amount"], 0.95]
            ]
        }
    });

    let bundle = compile_mbql_all_dialects(&mbql).expect("bundle");
    assert_eq!(bundle.dialects.len(), Dialect::all().len());
    let ch = bundle.get(Dialect::ClickHouse).expect("clickhouse");
    assert!(ch.sql.contains("`events``prod`"));
    assert!(ch.sql.contains("toStartOfMonth(`ts`)"));
    assert!(ch.sql.contains("toStartOfWeek(`ts`, 1)"));
    assert!(ch.sql.contains("toStartOfDay(`ts`)"));
    assert!(ch.sql.contains("toStartOfHour(`ts`)"));
    assert!(ch.sql.contains("uniqExact(`user_id`)"));
    assert!(ch.sql.contains("quantileExact(0.5)(`amount`)"));
    assert!(ch.sql.contains("quantileExact(0.95)(`amount`)"));
    assert!(ch.sql.contains("{p1:String}"));
    assert!(ch.sql.contains("{p2:Float64}"));
    assert!(ch.sql.contains("{p3:Int64}"));
    assert!(ch.sql.contains("{p4:Bool}"));

    // CTE model + sandbox + masking in ClickHouse
    let cte = ModelCte {
        name: "card__7".into(),
        source: ModelCteSource::PersistedView {
            schema: Some("analytics".into()),
            view_name: "model_7_orders".into(),
            output_columns: vec!["tenant_id".into(), "email".into(), "amount".into()],
            sandboxes: vec![ActiveSandbox {
                table_name: "orders".into(),
                column_name: "tenant_id".into(),
                attribute_value: SqlValue::Text("acme".into()),
                allowed_fields: None,
            }],
            masks: vec![ActiveColumnMask {
                table_name: "orders".into(),
                column_name: "email".into(),
                strategy: MaskingStrategy::EmailMask,
                salt: None,
            }],
        },
    };
    let outer = json!({
        "type": "query",
        "query": {
            "source-table": "card__7",
            "aggregation": [["distinct", ["field", "email"]]]
        }
    });
    let compiled = compile_mbql_with_ctes_and_masks(
        &outer,
        Dialect::ClickHouse,
        &[cte],
        &[],
        &BTreeMap::new(),
    )
    .expect("ch cte");
    assert!(compiled.sql.starts_with("WITH `card__7` AS ("));
    assert!(compiled.sql.contains("position(toString(`email`)"));
    assert!(compiled.sql.contains("`tenant_id` = {p"));
    assert!(compiled.sql.contains("uniqExact(`email`)"));
}

proptest! {
    #[test]
    fn prop_rolling_zscore_and_iqr_never_panic(
        series in prop::collection::vec(-1e6f64..1e6f64, 0..40),
        window in prop::option::of(0usize..20),
        thresh in -10.0f64..10.0f64,
    ) {
        let z1 = metabase_rs_core::detect_rolling_zscore_anomaly(&series, window, thresh);
        let z2 = metabase_rs_core::detect_rolling_zscore_anomaly(&series, window, thresh);
        prop_assert_eq!(z1, z2);
        let q1 = metabase_rs_core::detect_iqr_anomaly(&series, window, thresh);
        let q2 = metabase_rs_core::detect_iqr_anomaly(&series, window, thresh);
        prop_assert_eq!(q1, q2);
    }

    #[test]
    fn prop_clickhouse_quote_ident_safe_and_deterministic(
        ident in "[a-zA-Z0-9_`\"';\\-\\s]{1,32}"
    ) {
        let q1 = Dialect::ClickHouse.quote_ident(&ident);
        let q2 = Dialect::ClickHouse.quote_ident(&ident);
        prop_assert_eq!(&q1, &q2);
        prop_assert!(q1.starts_with('`') && q1.ends_with('`'));
        let inner = &q1[1..q1.len() - 1];
        // Every backtick inside must be doubled (no unescaped single backtick)
        let stripped = inner.replace("``", "");
        prop_assert!(!stripped.contains('`'));
    }

    #[test]
    fn prop_alert_pii_redaction_scrubs_emails(
        local in "[a-z][a-z0-9]{2,10}",
        domain in "[a-z]{2,8}\\.[a-z]{2,4}"
    ) {
        let email = format!("{local}@{domain}");
        let ds = metabase_rs_core::DatasetResponse {
            status: "completed".into(),
            row_count: 1,
            running_time: 0,
            data: metabase_rs_core::DatasetData {
                cols: vec![
                    metabase_rs_core::DatasetColumn {
                        name: "email".into(),
                        display_name: "email".into(),
                        base_type: "type/Text".into(),
                        effective_type: "type/Text".into(),
                        source: "fields".into(),
                    },
                    metabase_rs_core::DatasetColumn {
                        name: "note".into(),
                        display_name: "note".into(),
                        base_type: "type/Text".into(),
                        effective_type: "type/Text".into(),
                        source: "fields".into(),
                    },
                ],
                rows: vec![vec![json!(&email), json!(format!("notify {email} now"))]],
                native_form: metabase_rs_core::NativeForm {
                    query: "SELECT 1".into(),
                    params: vec![],
                },
            },
        };
        let (redacted, fields) = metabase_rs_core::redact_alert_dataset(&ds, &[]);
        let dumped = serde_json::to_string(&redacted).expect("json");
        prop_assert!(!dumped.contains(&email));
        prop_assert!(fields.contains(&"email".to_string()));
        prop_assert!(fields.contains(&"note".to_string()));
    }

    #[test]
    fn prop_snowflake_and_bigquery_quote_ident_safe_and_deterministic(
        ident in "[a-zA-Z0-9_`\"';\\\\\\-\\s]{1,32}"
    ) {
        let sf1 = Dialect::Snowflake.quote_ident(&ident);
        let sf2 = Dialect::Snowflake.quote_ident(&ident);
        prop_assert_eq!(&sf1, &sf2);
        prop_assert!(sf1.starts_with('"') && sf1.ends_with('"'));
        let sf_inner = &sf1[1..sf1.len() - 1];
        prop_assert!(!sf_inner.replace("\"\"", "").contains('"'));

        let bq1 = Dialect::BigQuery.quote_ident(&ident);
        let bq2 = Dialect::BigQuery.quote_ident(&ident);
        prop_assert_eq!(&bq1, &bq2);
        prop_assert!(bq1.starts_with('`') && bq1.ends_with('`'));
        let bq_inner = &bq1[1..bq1.len() - 1];
        // Strip escaped pairs `\\` and `\``; zero unescaped backticks may remain.
        let mut chars = bq_inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                let next = chars.next();
                prop_assert!(matches!(next, Some('\\') | Some('`')));
            } else {
                prop_assert_ne!(c, '`');
            }
        }
    }

    #[test]
    fn prop_drill_compile_malformed_inputs_never_panic(
        field in "[a-zA-Z0-9_\\s;'\"]{0,24}",
        bucket in "[0-9\\-TQ:Zz a-zA-Z]{0,24}",
        val in "[a-zA-Z0-9'\"\\\\;\\-\\s]{0,32}",
    ) {
        let base = json!({
            "type": "query",
            "query": {
                "source-table": "orders",
                "breakout": [["field", "order_date", {"temporal-unit": "month"}]],
                "aggregation": [["sum", ["field", "revenue"]]]
            }
        });
        let a1 = metabase_rs_core::DashboardDrillAction::FilterEquals {
            field: field.clone(),
            value: json!(val.clone()),
        };
        let _ = metabase_rs_core::compile_drill_action(&base, &a1);

        let a2 = metabase_rs_core::DashboardDrillAction::FilterExclude {
            field: field.clone(),
            value: json!(val),
        };
        let _ = metabase_rs_core::compile_drill_action(&base, &a2);

        let a3 = metabase_rs_core::DashboardDrillAction::ZoomTimeGranularity {
            field,
            bucket_start: bucket,
            from_unit: TemporalUnit::Year,
            to_unit: None,
        };
        let _ = metabase_rs_core::compile_drill_action(&base, &a3);
    }

    #[test]
    fn prop_stable_slug_deterministic_and_alphanumeric(
        raw in "[^\\x00]{0,40}"
    ) {
        let s1 = metabase_rs_core::stable_slug(&raw);
        let s2 = metabase_rs_core::stable_slug(&raw);
        prop_assert_eq!(&s1, &s2);
        prop_assert!(!s1.is_empty());
        prop_assert!(s1.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'));
    }
}

#[test]
fn pass12_snowflake_and_bigquery_six_dialect_compilation() {
    use metabase_rs_core::compile_mbql_all_dialects;
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "sales\"raw`tbl",
            "expressions": {
                "tier_flag": ["case", [[["=", ["field", "tier"], "enterprise"], "VIP"]], {"default": "STD"}],
                "unit_margin": ["/", ["-", ["field", "revenue"], ["field", "cost"]], ["field", "revenue"]]
            },
            "filter": [
                "and",
                ["=", ["field", "region"], "EU"],
                ["contains", ["field", "note"], "vip", {"case-sensitive": false}],
                ["regex", ["field", "email"], "^[a-z]+@"]
            ],
            "breakout": [
                ["field", "order_date", {"temporal-unit": "month"}],
                ["field", "region"]
            ],
            "aggregation": [
                ["sum", ["field", "revenue"]],
                ["sum-where", ["field", "revenue"], ["=", ["field", "status"], "paid"]],
                ["share", ["=", ["field", "status"], "paid"]],
                ["percentile", ["field", "revenue"], 0.95],
                ["cum-sum", ["field", "revenue"]]
            ],
            "qualify": [">=", ["aggregation", 4], 500.0],
            "order-by": [["asc", ["field", "region"]]],
            "offset": 5
        }
    });

    let bundle = compile_mbql_all_dialects(&mbql).expect("6-dialect bundle");
    let keys: Vec<String> = bundle.dialects.keys().cloned().collect();
    assert_eq!(
        keys,
        vec![
            "bigquery",
            "clickhouse",
            "mysql",
            "postgres",
            "snowflake",
            "sqlite"
        ]
    );

    let sf = bundle.get(Dialect::Snowflake).expect("snowflake");
    assert!(sf.sql.contains("\"sales\"\"raw`tbl\""));
    assert!(sf.sql.contains("DATE_TRUNC('month', \"order_date\")"));
    assert!(sf
        .sql
        .contains("PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY \"revenue\")"));
    assert!(sf.sql.contains("IFF(\"status\" = :p"));
    assert!(sf.sql.contains("ILIKE :p"));
    assert!(sf.sql.contains("REGEXP_LIKE(\"email\""));
    assert!(sf.sql.contains("QUALIFY SUM(SUM(\"revenue\")) OVER ("));
    assert!(sf.sql.contains("OFFSET 5"));
    assert!(!sf.sql.contains("SELECT * FROM (SELECT"));

    let bq = bundle.get(Dialect::BigQuery).expect("bigquery");
    assert!(bq.sql.contains("`sales\"raw\\`tbl`"));
    assert!(bq.sql.contains("DATE_TRUNC(`order_date`, MONTH)"));
    assert!(bq
        .sql
        .contains("APPROX_QUANTILES(`revenue`, 100)[OFFSET(95)]"));
    assert!(bq.sql.contains("SAFE_DIVIDE("));
    assert!(bq.sql.contains("REGEXP_CONTAINS(`email`, @p"));
    assert!(bq.sql.contains("QUALIFY SUM(SUM(`revenue`)) OVER ("));
    assert!(bq.sql.contains("LIMIT 9223372036854775807 OFFSET 5"));

    // Postgres wraps QUALIFY into derived subquery so it executes cleanly on live PG16
    let pg = bundle.get(Dialect::Postgres).expect("postgres");
    assert!(pg.sql.starts_with("SELECT * FROM (SELECT "));
    assert!(pg
        .sql
        .contains("AS \"__mb_qualify\" WHERE \"__mb_qualify\".\"cum_sum\" >="));

    // DDL literal inlining for Snowflake (:pN) and BigQuery (@pN)
    let sf_ddl = metabase_rs_core::inline_sql_literals_for_ddl(sf).expect("sf ddl");
    assert!(!sf_ddl.contains(":p1"));
    assert!(sf_ddl.contains("'EU'"));
    let bq_ddl = metabase_rs_core::inline_sql_literals_for_ddl(bq).expect("bq ddl");
    assert!(!bq_ddl.contains("@p1"));
    assert!(bq_ddl.contains("'EU'"));
}

#[test]
fn pass12_dashboard_drill_through_and_cross_filter_with_sandbox_and_pii() {
    use metabase_rs_core::{ColumnMaskingPolicy, MaskingStrategy};
    let engine = SqliteEngine::in_memory().expect("engine");
    engine
        .execute_batch(
            "CREATE TABLE orders (
                id INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                region TEXT NOT NULL,
                status TEXT NOT NULL,
                email TEXT NOT NULL,
                cost REAL NOT NULL,
                revenue REAL NOT NULL,
                order_date TEXT NOT NULL
            );
            INSERT INTO orders VALUES
                (1, 'acme',   'EU', 'paid',     'alice@acme.io', 30.0, 100.0, '2025-01-15'),
                (2, 'acme',   'EU', 'paid',     'bob@acme.io',   40.0, 150.0, '2025-02-10'),
                (3, 'acme',   'US', 'refunded', 'carol@acme.io', 20.0,  80.0, '2025-04-20'),
                (4, 'globex', 'EU', 'paid',     'evil@globex.de',90.0, 900.0, '2025-01-20');",
        )
        .expect("seed");

    let catalog = Catalog::in_memory().expect("cat");
    let db = catalog
        .register_sqlite_database("DrillDB", ":memory:")
        .expect("db");
    catalog
        .sync_sqlite_connection(db.id, engine.connection())
        .expect("sync");

    let grp = catalog.create_group("Acme Drillers").expect("grp");
    let alice = catalog
        .create_user("alice@acme.io", "Alice", "D", "pw-1234", false)
        .expect("user");
    catalog.add_user_to_group(alice.id, grp.id).expect("add");
    catalog
        .set_user_attribute(alice.id, "tenant_id", "acme")
        .expect("attr");
    let alice = catalog.get_user(alice.id).expect("reload");
    catalog
        .set_table_permission(grp.id, db.id, "orders", PermissionLevel::Read)
        .expect("perm");
    catalog
        .set_table_sandbox(&TableSandboxPolicy {
            group_id: grp.id,
            database_id: db.id,
            table_name: "orders".into(),
            column_name: "tenant_id".into(),
            attribute_key: "tenant_id".into(),
            allowed_fields: Some(vec![
                "id".into(),
                "tenant_id".into(),
                "region".into(),
                "status".into(),
                "email".into(),
                "revenue".into(),
                "order_date".into(),
            ]),
        })
        .expect("sb");
    catalog
        .set_column_masking_policy(&ColumnMaskingPolicy {
            group_id: grp.id,
            database_id: db.id,
            table_name: "orders".into(),
            column_name: "email".into(),
            strategy: MaskingStrategy::EmailMask,
            salt: None,
        })
        .expect("mask");

    let card_trend = catalog
        .create_card(
            &CreateCardInput {
                name: "Yearly Revenue Trend".into(),
                description: None,
                database_id: Some(db.id),
                collection_id: None,
                dataset_query: json!({
                    "database": db.id,
                    "type": "query",
                    "query": {
                        "source-table": "orders",
                        "breakout": [["field", "order_date", {"temporal-unit": "year"}]],
                        "aggregation": [["sum", ["field", "revenue"]]],
                        "order-by": [["asc", ["field", "order_date", {"temporal-unit": "year"}]]]
                    }
                }),
                display: "line".into(),
                visualization_settings: json!({}),
                is_model: false,
            },
            None,
        )
        .expect("card_trend");
    let card_region = catalog
        .create_card(
            &CreateCardInput {
                name: "Revenue by Region".into(),
                description: None,
                database_id: Some(db.id),
                collection_id: None,
                dataset_query: json!({
                    "database": db.id,
                    "type": "query",
                    "query": {
                        "source-table": "orders",
                        "breakout": [["field", "region"]],
                        "aggregation": [["sum", ["field", "revenue"]]],
                        "order-by": [["asc", ["field", "region"]]]
                    }
                }),
                display: "bar".into(),
                visualization_settings: json!({}),
                is_model: false,
            },
            None,
        )
        .expect("card_region");
    let dash = catalog
        .create_dashboard(
            &CreateDashboardInput {
                name: "Interactive Exec Board".into(),
                description: None,
                collection_id: None,
                parameters: vec![json!({"id": "p_region", "slug": "region", "type": "category"})],
            },
            None,
        )
        .expect("dash");
    let dc_trend = catalog
        .add_card_to_dashboard(
            dash.id,
            &AddDashcardInput {
                card_id: card_trend.id,
                row: 0,
                col: 0,
                size_x: 6,
                size_y: 4,
                parameter_mappings: vec![ParameterMapping {
                    parameter_id: "p_region".into(),
                    card_id: Some(card_trend.id),
                    target: json!(["dimension", ["field", "region"]]),
                }],
                visualization_settings: json!({}),
            },
        )
        .expect("dc1");
    let dc_region = catalog
        .add_card_to_dashboard(
            dash.id,
            &AddDashcardInput {
                card_id: card_region.id,
                row: 0,
                col: 6,
                size_x: 6,
                size_y: 4,
                parameter_mappings: vec![],
                visualization_settings: json!({}),
            },
        )
        .expect("dc2");

    // 1. Zoom Year -> Quarter -> Month -> Day under Acme sandbox (Globex 900 excluded!)
    let zoom_q = metabase_rs_core::execute_dashboard_drill_with_driver(
        &catalog,
        &engine,
        Some(&alice),
        dash.id,
        &metabase_rs_core::DashboardDrillRequest {
            dashcard_id: Some(dc_trend.id),
            card_id: None,
            drill: metabase_rs_core::DashboardDrillAction::ZoomTimeGranularity {
                field: "order_date".into(),
                bucket_start: "2025".into(),
                from_unit: TemporalUnit::Year,
                to_unit: None,
            },
            parameters: vec![],
            params: None,
            cross_filters: vec![],
            compile_only: false,
        },
    )
    .expect("zoom_q");
    assert!(zoom_q.sandboxed && zoom_q.masked);
    let q_ds = zoom_q.results[0].dataset.as_ref().expect("ds");
    assert_eq!(
        q_ds.data.rows,
        vec![
            vec![json!("2025-Q1"), json!(250.0)],
            vec![json!("2025-Q2"), json!(80.0)]
        ]
    );

    // 2. ViewUnderlyingRecords preserves row sandbox + field whitelist (no 'cost') + PII email_mask!
    let mut dims = BTreeMap::new();
    dims.insert("region".into(), json!("EU"));
    let underlying = metabase_rs_core::execute_dashboard_drill_with_driver(
        &catalog,
        &engine,
        Some(&alice),
        dash.id,
        &metabase_rs_core::DashboardDrillRequest {
            dashcard_id: Some(dc_region.id),
            card_id: None,
            drill: metabase_rs_core::DashboardDrillAction::ViewUnderlyingRecords {
                dimensions: dims,
                filters: vec![],
                time_bucket: None,
                limit: Some(50),
            },
            parameters: vec![],
            params: None,
            cross_filters: vec![],
            compile_only: false,
        },
    )
    .expect("underlying");
    let u_ds = underlying.results[0].dataset.as_ref().expect("ds");
    assert_eq!(u_ds.row_count, 2);
    let col_names: Vec<&str> = u_ds.data.cols.iter().map(|c| c.name.as_str()).collect();
    assert!(!col_names.contains(&"cost"));
    let dumped = serde_json::to_string(&u_ds.data.rows).expect("json");
    assert!(!dumped.contains("alice@acme.io"));
    assert!(!dumped.contains("globex"));
    assert!(dumped.contains("a***@acme.io"));

    // 3. Attempting filter-equals on hidden 'cost' column is DENIED by field-level sandbox
    let denied = metabase_rs_core::execute_dashboard_drill_with_driver(
        &catalog,
        &engine,
        Some(&alice),
        dash.id,
        &metabase_rs_core::DashboardDrillRequest {
            dashcard_id: Some(dc_region.id),
            card_id: None,
            drill: metabase_rs_core::DashboardDrillAction::FilterEquals {
                field: "cost".into(),
                value: json!(30.0),
            },
            parameters: vec![],
            params: None,
            cross_filters: vec![],
            compile_only: false,
        },
    )
    .expect("resp");
    assert_eq!(denied.results[0].status, "denied");
    assert!(denied.results[0].dataset.is_none());

    // 4. Cross-filter dashboard clicking region='EU' with exclude_source=true
    let cf = metabase_rs_core::execute_dashboard_drill_with_driver(
        &catalog,
        &engine,
        Some(&alice),
        dash.id,
        &metabase_rs_core::DashboardDrillRequest {
            dashcard_id: Some(dc_region.id),
            card_id: None,
            drill: metabase_rs_core::DashboardDrillAction::CrossFilterDashboard {
                field: "region".into(),
                value: json!("EU"),
                parameter_id: Some("p_region".into()),
                slug: Some("region".into()),
                exclude_source: true,
                target_dashcard_ids: vec![],
            },
            parameters: vec![],
            params: None,
            cross_filters: vec![],
            compile_only: false,
        },
    )
    .expect("cf");
    assert_eq!(cf.card_count, 2);
    assert_eq!(cf.failed_count, 0);
    // Trend card filtered to EU (250.0); Region source card preserved (EU=250, US=80)
    assert_eq!(cf.results[0].action_applied, "cross-filter-mapped");
    assert_eq!(
        cf.results[0].dataset.as_ref().expect("d0").data.rows,
        vec![vec![json!("2025-01-01"), json!(250.0)]]
    );
    assert_eq!(cf.results[1].action_applied, "source-preserved");
    assert_eq!(cf.results[1].dataset.as_ref().expect("d1").row_count, 2);
}

#[test]
fn pass12_gitops_serialize_export_diff_dryrun_and_rollback() {
    use metabase_rs_core::{
        ColumnMaskingPolicy, CreateMetricInput, CreateSegmentInput, MaskingStrategy,
    };
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    let root = std::env::temp_dir().join(format!("mb_p12_ser_{nanos}"));
    let staging_dir = root.join("staging");
    let prod_dir = root.join("prod");
    let bad_dir = root.join("invalid");

    // Build Staging catalog with full entity graph
    let staging = Catalog::in_memory().expect("staging");
    let db = staging
        .register_sqlite_database("Warehouse", ":memory:")
        .expect("db");
    let grp = staging.create_group("BI Readers").expect("grp");
    let col = staging
        .create_collection("Finance", Some("KPIs"), Some("#112233"), None)
        .expect("col");
    let seg = staging
        .create_segment(
            &CreateSegmentInput {
                name: "Paid Orders".into(),
                description: None,
                database_id: Some(db.id),
                table_name: Some("orders".into()),
                table_id: None,
                definition: json!({"filter": ["=", ["field", "status"], "paid"]}),
            },
            None,
        )
        .expect("seg");
    let met = staging
        .create_metric(
            &CreateMetricInput {
                name: "Net Revenue".into(),
                description: None,
                database_id: Some(db.id),
                table_name: Some("orders".into()),
                table_id: None,
                definition: json!({"aggregation": ["sum", ["field", "revenue"]], "filter": ["segment", seg.id]}),
            },
            None,
        )
        .expect("met");
    let model = staging
        .create_card(
            &CreateCardInput {
                name: "Clean Orders Model".into(),
                description: None,
                database_id: Some(db.id),
                collection_id: Some(col.id),
                dataset_query: json!({
                    "database": db.id,
                    "type": "query",
                    "query": {"source-table": "orders", "filter": ["segment", seg.id]}
                }),
                display: "table".into(),
                visualization_settings: json!({}),
                is_model: true,
            },
            None,
        )
        .expect("model");
    let card = staging
        .create_card(
            &CreateCardInput {
                name: "Revenue Card".into(),
                description: None,
                database_id: Some(db.id),
                collection_id: Some(col.id),
                dataset_query: json!({
                    "database": db.id,
                    "type": "query",
                    "query": {
                        "source-table": format!("card__{}", model.id),
                        "aggregation": [["metric", met.id]]
                    }
                }),
                display: "scalar".into(),
                visualization_settings: json!({}),
                is_model: false,
            },
            None,
        )
        .expect("card");
    let dash = staging
        .create_dashboard(
            &CreateDashboardInput {
                name: "Finance Exec".into(),
                description: None,
                collection_id: Some(col.id),
                parameters: vec![],
            },
            None,
        )
        .expect("dash");
    staging
        .add_card_to_dashboard(
            dash.id,
            &AddDashcardInput {
                card_id: card.id,
                row: 0,
                col: 0,
                size_x: 6,
                size_y: 4,
                parameter_mappings: vec![],
                visualization_settings: json!({}),
            },
        )
        .expect("dc");
    staging
        .create_alert(
            &CreateAlertInput {
                name: "Revenue Floor".into(),
                card_id: card.id,
                condition: AlertConditionType::Goal,
                goal_value: Some(1000.0),
                goal_comparison: GoalComparison::Below,
                channel_type: AlertChannelType::Webhook,
                channel_target: "https://hooks.example.org/fin?token=SUPER_SECRET_TOKEN".into(),
                ..Default::default()
            },
            None,
        )
        .expect("alert");
    staging
        .set_table_permission(grp.id, db.id, "orders", PermissionLevel::Read)
        .expect("tp");
    staging
        .set_collection_permission(grp.id, col.id, PermissionLevel::Read)
        .expect("cp");
    staging
        .set_table_sandbox(&TableSandboxPolicy {
            group_id: grp.id,
            database_id: db.id,
            table_name: "orders".into(),
            column_name: "tenant_id".into(),
            attribute_key: "tenant_id".into(),
            allowed_fields: None,
        })
        .expect("sb");
    staging
        .set_column_masking_policy(&ColumnMaskingPolicy {
            group_id: grp.id,
            database_id: db.id,
            table_name: "orders".into(),
            column_name: "email".into(),
            strategy: MaskingStrategy::EmailMask,
            salt: None,
        })
        .expect("mask");

    let exp = metabase_rs_core::serialize_export_to_dir(&staging, &staging_dir).expect("export");
    assert!(exp.total_entities >= 12);
    // Secret must NEVER appear on disk
    let alert_yaml =
        std::fs::read_to_string(staging_dir.join("alerts/revenue_floor.yaml")).expect("alert yaml");
    assert!(!alert_yaml.contains("SUPER_SECRET_TOKEN"));
    // Stable slugs, zero numeric card__/segment/metric IDs
    let card_yaml =
        std::fs::read_to_string(staging_dir.join("cards/revenue_card.yaml")).expect("card yaml");
    assert!(card_yaml.contains("card_slug__clean_orders_model"));
    assert!(card_yaml.contains("metric_slug__net_revenue"));
    assert!(!card_yaml.contains("card__1"));

    // Dry-run against fresh Prod catalog: succeeds AND leaves Prod untouched!
    let prod = Catalog::in_memory().expect("prod");
    let dry = metabase_rs_core::serialize_apply_from_dir(
        &prod,
        &staging_dir,
        metabase_rs_core::SerializeApplyOptions {
            dry_run: true,
            prune: false,
        },
    )
    .expect("dry run");
    assert!(dry.dry_run && dry.rolled_back && !dry.applied);
    assert!(prod.list_cards(None).expect("cards").is_empty());
    assert!(prod.list_dashboards().expect("dashes").is_empty());

    // Real apply -> Prod now matches Staging; 2nd apply is 100% idempotent (0 changes!)
    let applied1 = metabase_rs_core::serialize_apply_from_dir(
        &prod,
        &staging_dir,
        metabase_rs_core::SerializeApplyOptions::default(),
    )
    .expect("apply 1");
    assert!(applied1.applied && !applied1.rolled_back);
    assert_eq!(prod.list_cards(None).expect("cards").len(), 2);
    assert_eq!(
        prod.list_segments(None, None, false).expect("segs").len(),
        1
    );
    assert_eq!(prod.list_metrics(None, None, false).expect("mets").len(), 1);

    let applied2 = metabase_rs_core::serialize_apply_from_dir(
        &prod,
        &staging_dir,
        metabase_rs_core::SerializeApplyOptions::default(),
    )
    .expect("apply 2");
    assert!(applied2.diff.is_clean);
    assert_eq!(applied2.created, 0);
    assert_eq!(applied2.updated, 0);

    // Export Prod -> Staging vs Prod diff is 100% clean
    metabase_rs_core::serialize_export_to_dir(&prod, &prod_dir).expect("exp prod");
    let diff_clean =
        metabase_rs_core::serialize_diff_dirs(&staging_dir, &prod_dir).expect("diff clean");
    assert!(diff_clean.is_clean);

    // Validation error rolls back atomically (corrupted card_slug in dashboard -> 0 partial changes!)
    std::fs::create_dir_all(bad_dir.join("cards")).expect("mkdir");
    std::fs::create_dir_all(bad_dir.join("dashboards")).expect("mkdir");
    std::fs::write(
        bad_dir.join("cards/extra_card.yaml"),
        "kind: card\nslug: extra_card\nname: Should Rollback\ndatabase_name: Warehouse\ndisplay: table\nis_model: false\ndataset_query:\n  type: query\n  query:\n    source-table: orders\n",
    )
    .expect("w1");
    std::fs::write(
        bad_dir.join("dashboards/broken_dash.yaml"),
        "kind: dashboard\nslug: broken_dash\nname: Broken Dash\ndashcards:\n  - card_slug: nonexistent_card_xyz\n",
    )
    .expect("w2");
    let err = metabase_rs_core::serialize_apply_from_dir(
        &prod,
        &bad_dir,
        metabase_rs_core::SerializeApplyOptions::default(),
    );
    assert!(err.is_err());
    assert_eq!(prod.list_cards(None).expect("cards intact").len(), 2);

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn test_pass13_windows_all_6_dialects_and_live_sqlite() {
    use metabase_rs_core::{
        compile_mbql_all_dialects, compile_window_function, Dialect, NullsOrder, SqliteEngine,
        WindowFrame, WindowFrameBound, WindowFrameUnits, WindowFunction, WindowOrderItem,
        WindowSpec,
    };

    // 1. Typed window compiler across all 6 dialects (incl. MySQL NULLS LAST & ClickHouse lagInFrame)
    let rank_spec = WindowSpec {
        partition_by: vec!["\"region\"".to_string()],
        order_by: vec![WindowOrderItem::desc("\"revenue\"").with_nulls(NullsOrder::Last)],
        frame: None,
    };
    let mysql_rank =
        compile_window_function(&WindowFunction::DenseRank, &rank_spec, Dialect::Mysql)
            .expect("mysql dense_rank");
    assert!(mysql_rank.contains("DENSE_RANK() OVER (PARTITION BY"));
    assert!(mysql_rank.contains("IS NULL) ASC"));

    let ch_lag = compile_window_function(
        &WindowFunction::Lag {
            expr_sql: "`revenue`".into(),
            offset: 1,
            default_sql: Some("0".into()),
        },
        &WindowSpec {
            partition_by: vec!["`region`".into()],
            order_by: vec![WindowOrderItem::asc("`order_date`")],
            frame: None,
        },
        Dialect::ClickHouse,
    )
    .expect("clickhouse lagInFrame");
    assert!(ch_lag.contains("lagInFrame(`revenue`, 1, 0) OVER (PARTITION BY `region` ORDER BY `order_date` ASC ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING)"));

    // Invalid frames & zero offsets are strictly rejected
    assert!(WindowFrame {
        units: WindowFrameUnits::Rows,
        start: WindowFrameBound::Following(2),
        end: WindowFrameBound::Preceding(1),
    }
    .validate()
    .is_err());
    assert!(compile_window_function(
        &WindowFunction::RowNumber,
        &WindowSpec {
            partition_by: vec![],
            order_by: vec![],
            frame: Some(WindowFrame::unbounded_preceding_to_current_row()),
        },
        Dialect::Postgres
    )
    .is_err());
    assert!(compile_window_function(
        &WindowFunction::MovingAvg {
            expr_sql: "\"revenue\"".into(),
            window_size: 0,
        },
        &WindowSpec::default(),
        Dialect::Postgres
    )
    .is_err());

    // 2. Full MBQL query with all 8 analytical window operators compiled across ALL 6 warehouses
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "daily_sales",
            "breakout": [["field", "region"], ["field", "sale_date"]],
            "aggregation": [
                ["aggregation-options", ["sum", ["field", "revenue"]], {"display-name": "rev"}],
                ["aggregation-options", ["row-number", {"partition-by": [["field", "region"]], "order-by": [["asc", ["field", "sale_date"]]]}], {"display-name": "rn"}],
                ["aggregation-options", ["rank", {"partition-by": [["field", "region"]], "order-by": [["desc", ["sum", ["field", "revenue"]]]]}], {"display-name": "rk"}],
                ["aggregation-options", ["dense-rank", {"partition-by": [["field", "region"]], "order-by": [["desc", ["sum", ["field", "revenue"]]]]}], {"display-name": "drk"}],
                ["aggregation-options", ["lag", ["sum", ["field", "revenue"]], 1, 0, {"partition-by": [["field", "region"]], "order-by": [["asc", ["field", "sale_date"]]]}], {"display-name": "prev_rev"}],
                ["aggregation-options", ["lead", ["sum", ["field", "revenue"]], 1, 0, {"partition-by": [["field", "region"]], "order-by": [["asc", ["field", "sale_date"]]]}], {"display-name": "next_rev"}],
                ["aggregation-options", ["cum_sum", ["sum", ["field", "revenue"]], {"partition-by": [["field", "region"]], "order-by": [["asc", ["field", "sale_date"]]]}], {"display-name": "running_rev"}],
                ["aggregation-options", ["moving-avg", ["sum", ["field", "revenue"]], 3, {"partition-by": [["field", "region"]], "order-by": [["asc", ["field", "sale_date"]]]}], {"display-name": "ma3"}],
                ["aggregation-options", ["pct-change", ["sum", ["field", "revenue"]], "mom", {"as-percent": true, "partition-by": [["field", "region"]], "order-by": [["asc", ["field", "sale_date"]]]}], {"display-name": "mom_pct"}]
            ],
            "order-by": [["asc", ["field", "region"]], ["asc", ["field", "sale_date"]]]
        }
    });
    let all6 = compile_mbql_all_dialects(&mbql).expect("compile all 6");
    assert_eq!(all6.dialects.len(), 6);
    assert!(all6
        .get(Dialect::Postgres)
        .expect("pg")
        .sql
        .contains("ROWS BETWEEN 2 PRECEDING AND CURRENT ROW"));
    assert!(all6
        .get(Dialect::BigQuery)
        .expect("bq")
        .sql
        .contains("SAFE_DIVIDE("));
    assert!(all6
        .get(Dialect::ClickHouse)
        .expect("ch")
        .sql
        .contains("lagInFrame("));
    assert!(all6
        .get(Dialect::ClickHouse)
        .expect("ch")
        .sql
        .contains("leadInFrame("));
    assert!(all6
        .get(Dialect::ClickHouse)
        .expect("ch")
        .sql
        .contains("nullIf("));
    assert!(all6
        .get(Dialect::Snowflake)
        .expect("sf")
        .sql
        .contains(":p1"));
    assert!(all6.get(Dialect::BigQuery).expect("bq").sql.contains("@p1"));

    // 3. Execute live on SQLite including zero-baseline pct_change safety!
    let engine = SqliteEngine::in_memory().expect("sqlite");
    engine
        .execute_batch(
            r#"
            CREATE TABLE daily_sales (id INTEGER PRIMARY KEY, region TEXT, sale_date TEXT, revenue REAL);
            INSERT INTO daily_sales VALUES
                (1, 'EU', '2025-01-01', 100.0),
                (2, 'EU', '2025-01-02', 200.0),
                (3, 'EU', '2025-01-03', 200.0),
                (4, 'EU', '2025-01-04', 0.0),
                (5, 'EU', '2025-01-05', 50.0);
            "#,
        )
        .expect("seed");
    let ds = engine.execute_mbql(&mbql).expect("exec windows sqlite");
    assert_eq!(ds.row_count, 5);
    // Row 0: rev=100, rn=1, rk=3, drk=2, prev=0, next=200, cum=100, ma3=100, mom=NULL
    assert_eq!(ds.data.rows[0][3], json!(1));
    assert_eq!(ds.data.rows[0][4], json!(3));
    assert_eq!(ds.data.rows[0][5], json!(2));
    assert_eq!(ds.data.rows[0][6], json!(0));
    assert_eq!(ds.data.rows[0][7], json!(200.0));
    assert_eq!(ds.data.rows[0][8], json!(100.0));
    assert_eq!(ds.data.rows[0][10], Value::Null);
    // Row 1: rev=200, mom_pct=(200-100)/100*100 = 100.0
    assert_eq!(ds.data.rows[1][10], json!(100.0));
    // Row 2: rev=200, rk=1 (tie with row 1!), drk=1, cum=500, ma3=(100+200+200)/3
    assert_eq!(ds.data.rows[2][4], json!(1));
    assert_eq!(ds.data.rows[2][5], json!(1));
    assert_eq!(ds.data.rows[2][8], json!(500.0));
    // Row 4: previous row revenue was 0.0 -> zero-division MUST yield NULL safely!
    assert_eq!(ds.data.rows[4][10], Value::Null);
}

#[test]
fn test_pass13_cohort_retention_matrix_all_6_dialects_and_sandboxed_sqlite() {
    use metabase_rs_core::{
        compile_cohort_retention_all_dialects, execute_cohort_retention_with_driver, Catalog,
        CohortRetentionRequest, PermissionLevel, SqliteEngine, TableSandboxPolicy,
    };

    let req = CohortRetentionRequest {
        database: Some(1),
        source_table: "events".into(),
        entity_column: "user_id".into(),
        timestamp_column: "event_date".into(),
        cohort_unit: "month".into(),
        max_periods: 3,
        filter: Some(json!(["=", ["field", "event_type"], "active"])),
        dialect: None,
        compile_only: false,
    };
    let all6 = compile_cohort_retention_all_dialects(&req).expect("cohort 6 dialects");
    assert_eq!(all6.len(), 6);
    assert!(all6["postgres"].sql.contains("DATE_TRUNC('month'"));
    assert!(all6["clickhouse"].sql.contains("uniqExact("));
    assert!(all6["bigquery"].sql.contains("SAFE_DIVIDE("));
    assert!(all6["snowflake"].sql.contains("DATEDIFF('month'"));

    let engine = SqliteEngine::in_memory().expect("sqlite");
    engine
        .execute_batch(
            r#"
            CREATE TABLE events (id INTEGER PRIMARY KEY, tenant_id TEXT, user_id TEXT, event_type TEXT, event_date TEXT);
            INSERT INTO events VALUES
                (1, 'acme', 'u1', 'active', '2025-01-05'),
                (2, 'acme', 'u1', 'active', '2025-02-10'),
                (3, 'acme', 'u1', 'active', '2025-03-15'),
                (4, 'acme', 'u2', 'active', '2025-01-20'),
                (5, 'acme', 'u2', 'active', '2025-03-01'),
                (6, 'acme', 'u3', 'active', '2025-02-04'),
                (7, 'globex', 'g1', 'active', '2025-01-11'),
                (8, 'globex', 'g2', 'active', '2025-01-12');
            "#,
        )
        .expect("seed events");
    let catalog = Catalog::in_memory().expect("cat");
    let db = catalog
        .register_sqlite_database("Cohort DB", ":memory:")
        .expect("db");
    catalog
        .sync_sqlite_connection(db.id, engine.connection())
        .expect("sync");

    let grp = catalog.create_group("Acme Cohort Analysts").expect("grp");
    let alice = catalog
        .create_user("alice@acme.io", "Alice", "C", "pw-1234", false)
        .expect("alice");
    catalog.add_user_to_group(alice.id, grp.id).expect("add");
    catalog
        .set_user_attribute(alice.id, "tenant_id", "acme")
        .expect("attr");
    catalog
        .set_table_permission(grp.id, db.id, "events", PermissionLevel::Read)
        .expect("perm");
    catalog
        .set_table_sandbox(&TableSandboxPolicy {
            group_id: grp.id,
            database_id: db.id,
            table_name: "events".into(),
            column_name: "tenant_id".into(),
            attribute_key: "tenant_id".into(),
            allowed_fields: Some(vec![
                "tenant_id".into(),
                "user_id".into(),
                "event_type".into(),
                "event_date".into(),
            ]),
        })
        .expect("sb");
    let alice = catalog.get_user(alice.id).expect("reload");

    let matrix = execute_cohort_retention_with_driver(&catalog, &engine, Some(&alice), db.id, &req)
        .expect("exec cohort");
    assert_eq!(matrix.total_entities, 3); // strictly acme only (u1, u2, u3), globex excluded!
    assert_eq!(matrix.cohorts.len(), 2);
    // 2025-01-01 cohort: size=2 (u1, u2); P0=100%, P1=50% (u1), P2=100% (u1, u2)
    assert_eq!(matrix.cohorts[0].cohort_period, "2025-01-01");
    assert_eq!(matrix.cohorts[0].cohort_size, 2);
    assert_eq!(matrix.cohorts[0].periods[0].retention_pct, 100.0);
    assert_eq!(matrix.cohorts[0].periods[1].retention_pct, 50.0);
    assert_eq!(matrix.cohorts[0].periods[2].retention_pct, 100.0);
    // 2025-02-01 cohort: size=1 (u3); P0=100%, P1=0%, P2=0%
    assert_eq!(matrix.cohorts[1].cohort_period, "2025-02-01");
    assert_eq!(matrix.cohorts[1].cohort_size, 1);
    assert_eq!(matrix.cohorts[1].periods[1].retention_pct, 0.0);
}

#[test]
fn test_pass13_advisor_pg_explain_json_seq_scan_sort_spill_nested_loop_and_joins() {
    use metabase_rs_core::{analyze_postgres_explain_json, AdvisorFindingKind, AdvisorSeverity};

    let heavy_plan = json!([{
        "Plan": {
            "Node Type": "Sort",
            "Startup Cost": 1200.0,
            "Total Cost": 1850.0,
            "Plan Rows": 10000,
            "Actual Rows": 10000,
            "Actual Loops": 1,
            "Sort Key": ["o.created_at DESC"],
            "Sort Method": "external merge",
            "Sort Space Type": "Disk",
            "Sort Space Used": 2450,
            "Shared Hit Blocks": 800,
            "Shared Read Blocks": 200,
            "Temp Read Blocks": 310,
            "Temp Written Blocks": 315,
            "Plans": [{
                "Node Type": "Nested Loop",
                "Join Filter": "(o.customer_id = c.id)",
                "Startup Cost": 0.0,
                "Total Cost": 1150.0,
                "Plan Rows": 10,
                "Actual Rows": 2500,
                "Actual Loops": 1,
                "Plans": [
                    {
                        "Node Type": "Seq Scan",
                        "Relation Name": "orders",
                        "Alias": "o",
                        "Startup Cost": 0.0,
                        "Total Cost": 620.0,
                        "Plan Rows": 10,
                        "Actual Rows": 2500,
                        "Actual Loops": 1,
                        "Filter": "(o.status = 'paid'::text)",
                        "Rows Removed by Filter": 7500
                    },
                    {
                        "Node Type": "Seq Scan",
                        "Relation Name": "customers",
                        "Alias": "c",
                        "Startup Cost": 0.0,
                        "Total Cost": 40.0,
                        "Plan Rows": 1,
                        "Actual Rows": 1,
                        "Actual Loops": 2500
                    }
                ]
            }]
        },
        "Planning Time": 0.4,
        "Execution Time": 95.2
    }]);

    let report = analyze_postgres_explain_json(&heavy_plan).expect("analyze heavy");
    assert_eq!(report.buffers.shared_hit_blocks, 800);
    assert_eq!(report.buffers.shared_read_blocks, 200);
    assert_eq!(report.buffers.cache_hit_ratio_pct, Some(80.0));
    assert_eq!(report.buffers.temp_written_blocks, 315);
    assert!(report
        .findings
        .iter()
        .any(|f| f.kind == AdvisorFindingKind::SeqScanFiltered));
    assert!(report.findings.iter().any(
        |f| f.kind == AdvisorFindingKind::SortSpill && f.severity == AdvisorSeverity::Critical
    ));
    assert!(report
        .findings
        .iter()
        .any(|f| f.kind == AdvisorFindingKind::NestedLoopRowMismatch));
    assert!(report
        .findings
        .iter()
        .any(|f| f.kind == AdvisorFindingKind::MissingJoinIndex));
    assert!(!report.index_recommendations.is_empty());
    assert!(report.index_recommendations.iter().all(|r| r
        .create_index_concurrently_sql
        .starts_with("CREATE INDEX CONCURRENTLY IF NOT EXISTS ")));
    assert!(report.query_cost_score >= 80.0);
    assert_eq!(report.performance_grade, "F");

    // Clean indexed plan yields Grade A & 0 findings
    let indexed_plan = json!([{
        "Plan": {
            "Node Type": "Index Scan",
            "Index Name": "idx_orders_status",
            "Relation Name": "orders",
            "Startup Cost": 0.29,
            "Total Cost": 8.31,
            "Plan Rows": 5,
            "Actual Rows": 5,
            "Actual Loops": 1,
            "Shared Hit Blocks": 4,
            "Shared Read Blocks": 0
        },
        "Planning Time": 0.12,
        "Execution Time": 0.08
    }]);
    let clean = analyze_postgres_explain_json(&indexed_plan).expect("analyze clean");
    assert!(clean.findings.is_empty());
    assert!(clean.index_recommendations.is_empty());
    assert_eq!(clean.performance_grade, "A");
    assert!(clean.query_cost_score < 15.0);
    assert!(clean.query_cost_score < report.query_cost_score);
}

proptest! {
    #[test]
    fn prop_window_compiler_never_panics_and_is_deterministic(
        window_size in 0u64..12000,
        offset in 0u64..12000,
        as_percent in any::<bool>(),
        dialect_idx in 0usize..6,
    ) {
        use metabase_rs_core::{
            compile_window_function, Dialect, WindowFunction, WindowOrderItem, WindowSpec,
        };
        let dialect = Dialect::all()[dialect_idx];
        let spec = WindowSpec {
            partition_by: vec![dialect.quote_ident("region")],
            order_by: vec![WindowOrderItem::asc(dialect.quote_ident("dt"))],
            frame: None,
        };
        let col = dialect.quote_ident("revenue");
        let f1 = WindowFunction::MovingAvg { expr_sql: col.clone(), window_size };
        let r1a = compile_window_function(&f1, &spec, dialect);
        let r1b = compile_window_function(&f1, &spec, dialect);
        prop_assert_eq!(r1a, r1b);

        let f2 = WindowFunction::PctChange { expr_sql: col, offset, as_percent };
        let r2a = compile_window_function(&f2, &spec, dialect);
        let r2b = compile_window_function(&f2, &spec, dialect);
        prop_assert_eq!(r2a, r2b);
    }

    #[test]
    fn prop_advisor_arbitrary_plans_never_panic_and_score_bounded(
        total_cost in -100.0f64..100000.0,
        plan_rows in 0.0f64..100000.0,
        actual_rows in 0.0f64..100000.0,
        disk_spill in any::<bool>(),
        filter_str in "[a-zA-Z0-9_ .=<>'():\\$]{0,64}",
    ) {
        use metabase_rs_core::analyze_postgres_explain_json;
        let plan = json!([{
            "Plan": {
                "Node Type": if disk_spill { "Sort" } else { "Seq Scan" },
                "Relation Name": "orders",
                "Total Cost": total_cost,
                "Plan Rows": plan_rows,
                "Actual Rows": actual_rows,
                "Actual Loops": 1,
                "Filter": filter_str,
                "Sort Key": ["created_at DESC"],
                "Sort Space Type": if disk_spill { "Disk" } else { "Memory" },
                "Sort Method": if disk_spill { "external merge" } else { "quicksort" },
                "Temp Written Blocks": if disk_spill { 42 } else { 0 }
            }
        }]);
        let r1 = analyze_postgres_explain_json(&plan).expect("never error on valid json plan");
        let r2 = analyze_postgres_explain_json(&plan).expect("deterministic");
        prop_assert_eq!(&r1, &r2);
        prop_assert!((0.0..=100.0).contains(&r1.query_cost_score));
        prop_assert!(["A", "B", "C", "D", "F"].contains(&r1.performance_grade.as_str()));
    }

    #[test]
    fn prop_scoped_cache_key_deterministic_and_isolates_roles_and_tenants(
        sql_spaces in 1usize..5,
        tenant_a in "[a-z0-9]{1,12}",
        tenant_b in "[a-z0-9]{1,12}",
        dialect_idx in 0usize..6,
    ) {
        use metabase_rs_core::{
            build_scoped_cache_key, ActiveColumnMask, ActiveSandbox, CompiledSql, Dialect,
            MaskingStrategy, SqlValue,
        };
        let dialect = Dialect::all()[dialect_idx];
        let pad = " ".repeat(sql_spaces);
        let c1 = CompiledSql {
            dialect,
            sql: format!("SELECT{pad}\"id\"{pad}FROM{pad}\"orders\"{pad};"),
            params: vec![SqlValue::Int(42)],
        };
        let c2 = CompiledSql {
            dialect,
            sql: "SELECT \"id\" FROM \"orders\"".to_string(),
            params: vec![SqlValue::Int(42)],
        };
        let sb_a = vec![ActiveSandbox {
            table_name: "orders".into(),
            column_name: "tenant_id".into(),
            attribute_value: SqlValue::Text(tenant_a.clone()),
            allowed_fields: None,
        }];
        let sb_b = vec![ActiveSandbox {
            table_name: "orders".into(),
            column_name: "tenant_id".into(),
            attribute_value: SqlValue::Text(tenant_b.clone()),
            allowed_fields: None,
        }];
        let k_a1 = build_scoped_cache_key(1, dialect, &c1, &[3], false, &sb_a, &[], &["orders".into()]);
        let k_a2 = build_scoped_cache_key(1, dialect, &c2, &[3], false, &sb_a, &[], &["orders".into()]);
        prop_assert_eq!(&k_a1.key, &k_a2.key);
        prop_assert_eq!(&k_a1.digest, &k_a2.digest);

        let k_admin = build_scoped_cache_key(1, dialect, &c2, &[2], true, &[], &[], &["orders".into()]);
        prop_assert_ne!(&k_admin.key, &k_a1.key);

        let mask = vec![ActiveColumnMask {
            table_name: "orders".into(),
            column_name: "email".into(),
            strategy: MaskingStrategy::EmailMask,
            salt: None,
        }];
        let k_masked = build_scoped_cache_key(1, dialect, &c2, &[3], false, &sb_a, &mask, &["orders".into()]);
        prop_assert_ne!(&k_a1.key, &k_masked.key);
        prop_assert_ne!(&k_a1.pii_mask_hash, &k_masked.pii_mask_hash);

        if tenant_a != tenant_b {
            let k_b = build_scoped_cache_key(1, dialect, &c2, &[3], false, &sb_b, &[], &["orders".into()]);
            prop_assert_ne!(&k_a1.key, &k_b.key);
        }
    }

    #[test]
    fn prop_pass14_quality_parsers_and_validators_never_panic(
        raw in ".{0,80}",
    ) {
        use metabase_rs_core::{
            normalize_db_type_name, normalize_sql_for_cache, parse_iso_to_unix_secs,
            validate_persist_table_name,
        };
        let p1 = parse_iso_to_unix_secs(&raw);
        let p2 = parse_iso_to_unix_secs(&raw);
        prop_assert_eq!(p1, p2);

        let n1 = normalize_db_type_name(&raw);
        let n2 = normalize_db_type_name(&raw);
        prop_assert_eq!(n1, n2);

        let s1 = normalize_sql_for_cache(&raw);
        let s2 = normalize_sql_for_cache(&raw);
        prop_assert_eq!(s1, s2);

        let v1 = validate_persist_table_name(&raw);
        let v2 = validate_persist_table_name(&raw);
        prop_assert_eq!(v1, v2);
    }
}

#[test]
fn test_pass14_scoped_cache_isolation_normalization_and_per_table_invalidation() {
    use metabase_rs_core::{
        build_scoped_cache_key, normalize_sql_for_cache, ActiveColumnMask, ActiveSandbox,
        CompiledSql, DatasetData, DatasetResponse, Dialect, MaskingStrategy, NativeForm,
        QueryCache, SqlValue,
    };
    use std::time::Duration;

    // 1. Whitespace normalization preserves string literals verbatim.
    let n1 = normalize_sql_for_cache("SELECT   'a  b'  , \"col\"  FROM   orders ; ");
    let n2 = normalize_sql_for_cache("SELECT 'a  b' , \"col\" FROM orders");
    assert_eq!(n1, n2);
    assert!(n1.contains("'a  b'"));

    // 2. Scoped cache keys strictly isolate admin vs restricted, tenants, and PII masks.
    let compiled = CompiledSql {
        dialect: Dialect::Postgres,
        sql: "SELECT \"id\", \"email\" FROM \"orders\" WHERE \"status\" = $1".into(),
        params: vec![SqlValue::Text("paid".into())],
    };
    let sb_acme = vec![ActiveSandbox {
        table_name: "orders".into(),
        column_name: "tenant_id".into(),
        attribute_value: SqlValue::Text("acme".into()),
        allowed_fields: Some(vec!["id".into(), "email".into(), "status".into()]),
    }];
    let sb_globex = vec![ActiveSandbox {
        table_name: "orders".into(),
        column_name: "tenant_id".into(),
        attribute_value: SqlValue::Text("globex".into()),
        allowed_fields: Some(vec!["id".into(), "email".into(), "status".into()]),
    }];
    let mask_email = vec![ActiveColumnMask {
        table_name: "orders".into(),
        column_name: "email".into(),
        strategy: MaskingStrategy::EmailMask,
        salt: None,
    }];

    let k_admin = build_scoped_cache_key(
        1,
        Dialect::Postgres,
        &compiled,
        &[2],
        true,
        &[],
        &[],
        &["orders".into()],
    );
    let k_acme = build_scoped_cache_key(
        1,
        Dialect::Postgres,
        &compiled,
        &[3],
        false,
        &sb_acme,
        &[],
        &["orders".into()],
    );
    let k_acme_masked = build_scoped_cache_key(
        1,
        Dialect::Postgres,
        &compiled,
        &[3],
        false,
        &sb_acme,
        &mask_email,
        &["orders".into()],
    );
    let k_globex = build_scoped_cache_key(
        1,
        Dialect::Postgres,
        &compiled,
        &[3],
        false,
        &sb_globex,
        &[],
        &["orders".into()],
    );

    assert_ne!(k_admin.key, k_acme.key);
    assert_ne!(k_acme.key, k_acme_masked.key);
    assert_ne!(k_acme.key, k_globex.key);
    assert_ne!(k_admin.sandbox_policy_hash, k_acme.sandbox_policy_hash);
    assert_ne!(k_acme.pii_mask_hash, k_acme_masked.pii_mask_hash);

    // 3. Per-table invalidation evicts ONLY entries referencing `orders`, keeping `products` warm!
    let dummy_ds = |tag: &str| DatasetResponse {
        data: DatasetData {
            rows: vec![vec![json!(tag)]],
            cols: vec![],
            native_form: NativeForm {
                query: tag.into(),
                params: vec![],
            },
        },
        row_count: 1,
        status: "completed".into(),
        running_time: 1,
    };

    let k_join = build_scoped_cache_key(
        1,
        Dialect::Postgres,
        &CompiledSql {
            dialect: Dialect::Postgres,
            sql: "SELECT * FROM orders JOIN customers ON orders.customer_id = customers.id".into(),
            params: vec![],
        },
        &[2],
        true,
        &[],
        &[],
        &["orders".into(), "customers".into()],
    );
    let k_products = build_scoped_cache_key(
        1,
        Dialect::Postgres,
        &CompiledSql {
            dialect: Dialect::Postgres,
            sql: "SELECT * FROM products".into(),
            params: vec![],
        },
        &[2],
        true,
        &[],
        &[],
        &["products".into()],
    );

    let mut cache = QueryCache::new(10, Duration::from_secs(60));
    cache.put_scoped(&k_admin, dummy_ds("admin_orders"));
    cache.put_scoped(&k_acme, dummy_ds("acme_orders"));
    cache.put_scoped(&k_join, dummy_ds("join_orders_customers"));
    cache.put_scoped(&k_products, dummy_ds("products"));

    assert_eq!(
        cache.get(&k_products.key).expect("hit").data.rows[0][0],
        json!("products")
    );
    let pre = cache.detailed_stats();
    assert_eq!(pre.entries, 4);
    assert_eq!(pre.tracked_tables.get("orders"), Some(&3));
    assert_eq!(pre.tracked_tables.get("products"), Some(&1));

    let removed = cache.invalidate_table(Some(1), "ORDERS");
    assert_eq!(removed, 3);
    assert!(cache.get(&k_admin.key).is_none());
    assert!(cache.get(&k_acme.key).is_none());
    assert!(cache.get(&k_join.key).is_none());
    assert_eq!(
        cache.get(&k_products.key).expect("still warm").data.rows[0][0],
        json!("products")
    );

    let post = cache.detailed_stats();
    assert_eq!(post.entries, 1);
    assert_eq!(post.table_invalidations, 1);
    assert_eq!(post.tracked_tables.get("orders"), None);
    assert_eq!(post.tracked_tables.get("products"), Some(&1));
}

#[test]
fn test_pass14_materialized_model_atomic_swap_freshness_and_lineage() {
    use metabase_rs_core::{
        materialize_model_sqlite, refresh_model_sqlite, validate_persist_table_name,
        AddDashcardInput, AlertChannelType, AlertConditionType, Catalog, CreateAlertInput,
        CreateCardInput, CreateDashboardInput, GoalComparison, MaterializeModelOptions,
        SqliteEngine,
    };

    assert!(validate_persist_table_name("monthly_rev_summary").is_ok());
    assert!(validate_persist_table_name("pg_class").is_err());
    assert!(validate_persist_table_name("sqlite_master").is_err());
    assert!(validate_persist_table_name("bad; DROP TABLE x").is_err());

    let engine = SqliteEngine::in_memory().expect("sqlite");
    engine
        .execute_batch(
            "CREATE TABLE orders (id INTEGER PRIMARY KEY, region TEXT, status TEXT, revenue REAL);
             INSERT INTO orders VALUES (1, 'EU', 'paid', 200.0), (2, 'US', 'paid', 350.0), (3, 'EU', 'refunded', 50.0);",
        )
        .expect("seed");
    let catalog = Catalog::in_memory().expect("cat");
    let db = catalog
        .register_sqlite_database("MatDB", ":memory:")
        .expect("db");
    catalog
        .sync_sqlite_connection(db.id, engine.connection())
        .expect("sync");

    let model = catalog
        .create_card(
            &CreateCardInput {
                name: "Paid Regional Summary".into(),
                description: None,
                database_id: Some(db.id),
                collection_id: None,
                dataset_query: json!({
                    "database": db.id,
                    "type": "query",
                    "query": {
                        "source-table": "orders",
                        "filter": ["=", ["field", "status"], "paid"],
                        "breakout": [["field", "region"]],
                        "aggregation": [["sum", ["field", "revenue"]]]
                    }
                }),
                display: "table".into(),
                visualization_settings: json!({}),
                is_model: true,
            },
            None,
        )
        .expect("model");

    let child_card = catalog
        .create_card(
            &CreateCardInput {
                name: "Regional Paid KPI".into(),
                description: None,
                database_id: Some(db.id),
                collection_id: None,
                dataset_query: json!({
                    "database": db.id,
                    "type": "query",
                    "query": {
                        "source-table": format!("card__{}", model.id),
                        "order-by": [["asc", ["field", "region"]]]
                    }
                }),
                display: "bar".into(),
                visualization_settings: json!({}),
                is_model: false,
            },
            None,
        )
        .expect("child");
    let dash = catalog
        .create_dashboard(
            &CreateDashboardInput {
                name: "Exec Summary".into(),
                description: None,
                collection_id: None,
                parameters: vec![],
            },
            None,
        )
        .expect("dash");
    catalog
        .add_card_to_dashboard(
            dash.id,
            &AddDashcardInput {
                card_id: child_card.id,
                row: 0,
                col: 0,
                size_x: 6,
                size_y: 4,
                parameter_mappings: vec![],
                visualization_settings: json!({}),
            },
        )
        .expect("dc");
    let _alert = catalog
        .create_alert(
            &CreateAlertInput {
                name: "Paid Revenue Alert".into(),
                card_id: child_card.id,
                condition: AlertConditionType::Rows,
                goal_value: None,
                goal_upper_value: None,
                goal_comparison: GoalComparison::Above,
                anomaly_method: None,
                rolling_window: None,
                cooldown_secs: None,
                group_by_column: None,
                metric_column: None,
                pii_columns: vec![],
                channel_type: AlertChannelType::Webhook,
                channel_target: "https://hooks.example.com/rev".into(),
                cron_schedule: None,
                attachment_format: None,
                enabled: true,
            },
            None,
        )
        .expect("alert");

    let report = materialize_model_sqlite(
        &catalog,
        &engine,
        model.id,
        &MaterializeModelOptions {
            target_schema: None,
            target_table: Some("paid_regional_summary".into()),
            storage_kind: Some("table".into()),
            recompute_definition: true,
        },
    )
    .expect("materialize");
    assert_eq!(report.storage_kind, "table");
    assert!(report.atomic_swap);
    assert_eq!(report.refresh_count, 1);
    assert_eq!(report.record.row_count, 2);
    assert_eq!(report.record.view_name, "paid_regional_summary");
    assert!(report.refreshed_at_iso.ends_with('Z'));
    assert_eq!(report.lineage_upstream_tables, vec!["orders".to_string()]);
    assert!(report
        .lineage_downstream_assets
        .contains(&format!("card:{}", child_card.id)));
    assert!(report
        .lineage_downstream_assets
        .contains(&format!("dashboard:{}", dash.id)));

    // Insert new region APAC and atomically refresh!
    engine
        .execute_batch("INSERT INTO orders VALUES (4, 'APAC', 'paid', 900.0);")
        .expect("insert");
    let refreshed = refresh_model_sqlite(&catalog, &engine, model.id).expect("refresh");
    assert_eq!(refreshed.row_count, 3);
    assert_eq!(refreshed.refresh_count, 2);
}

#[test]
fn test_pass14_schema_drift_lineage_blast_radius_and_data_quality_profiler() {
    use metabase_rs_core::{
        detect_schema_drift_from_snapshot, profile_table_with_driver, AddDashcardInput,
        AlertChannelType, AlertConditionType, Catalog, ColumnMaskingPolicy, CreateAlertInput,
        CreateCardInput, CreateDashboardInput, CreateMetricInput, CreateSegmentInput,
        DataQualityAssertion, DriftKind, DriftSeverity, GoalComparison, LiveColumnSchema,
        LiveTableSchema, MaskingStrategy, PermissionLevel, QueryError, SchemaDriftOptions,
        SqliteEngine, TableProfileRequest, TableSandboxPolicy,
    };

    let engine = SqliteEngine::in_memory().expect("sqlite");
    engine
        .execute_batch(
            "CREATE TABLE orders (
                id INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                email TEXT NOT NULL,
                status TEXT,
                revenue REAL,
                quantity INTEGER NOT NULL,
                created_at TEXT NOT NULL
            );
            INSERT INTO orders VALUES
                (1, 'acme', 'alice@acme.io', 'paid', 200.0, 2, '2026-12-09T10:00:00Z'),
                (2, 'acme', 'bob@acme.io', 'paid', NULL, 1, '2026-12-10T08:00:00Z'),
                (3, 'acme', 'alice@acme.io', 'bad_status', 150.0, 3, '2026-12-10T09:00:00Z'),
                (4, 'globex', 'ceo@globex.de', 'paid', 999.0, 5, '2026-12-10T11:00:00Z');",
        )
        .expect("seed");
    let catalog = Catalog::in_memory().expect("cat");
    let db = catalog
        .register_sqlite_database("QualityDB", ":memory:")
        .expect("db");
    let meta = catalog
        .sync_sqlite_connection(db.id, engine.connection())
        .expect("sync");
    let orders_tbl_id = meta.tables[0].id;

    // Create governed segment, metric, card, dashboard, and alert depending on `orders.revenue` and `orders.status`
    let _seg = catalog
        .create_segment(
            &CreateSegmentInput {
                name: "Paid Orders".into(),
                description: None,
                database_id: Some(db.id),
                table_name: Some("orders".into()),
                table_id: None,
                definition: json!(["=", ["field", "status"], "paid"]),
            },
            None,
        )
        .expect("seg");
    let _met = catalog
        .create_metric(
            &CreateMetricInput {
                name: "Total Paid Revenue".into(),
                description: None,
                database_id: Some(db.id),
                table_name: Some("orders".into()),
                table_id: None,
                definition: json!({
                    "aggregation": ["sum", ["field", "revenue"]],
                    "filter": ["segment", "Paid Orders"]
                }),
            },
            None,
        )
        .expect("met");
    let card = catalog
        .create_card(
            &CreateCardInput {
                name: "Revenue Card".into(),
                description: None,
                database_id: Some(db.id),
                collection_id: None,
                dataset_query: json!({
                    "database": db.id,
                    "type": "query",
                    "query": {
                        "source-table": "orders",
                        "aggregation": [["metric", "Total Paid Revenue"]]
                    }
                }),
                display: "scalar".into(),
                visualization_settings: json!({}),
                is_model: false,
            },
            None,
        )
        .expect("card");
    let dash = catalog
        .create_dashboard(
            &CreateDashboardInput {
                name: "Revenue Board".into(),
                description: None,
                collection_id: None,
                parameters: vec![],
            },
            None,
        )
        .expect("dash");
    catalog
        .add_card_to_dashboard(
            dash.id,
            &AddDashcardInput {
                card_id: card.id,
                row: 0,
                col: 0,
                size_x: 6,
                size_y: 4,
                parameter_mappings: vec![],
                visualization_settings: json!({}),
            },
        )
        .expect("dc");
    let _alert = catalog
        .create_alert(
            &CreateAlertInput {
                name: "Revenue Drop Alert".into(),
                card_id: card.id,
                condition: AlertConditionType::Rows,
                goal_value: None,
                goal_upper_value: None,
                goal_comparison: GoalComparison::Above,
                anomaly_method: None,
                rolling_window: None,
                cooldown_secs: None,
                group_by_column: None,
                metric_column: None,
                pii_columns: vec![],
                channel_type: AlertChannelType::Webhook,
                channel_target: "https://hooks.example.com/a".into(),
                cron_schedule: None,
                attachment_format: None,
                enabled: true,
            },
            None,
        )
        .expect("alert");

    // 1. Drift check: drop `revenue`, rename `status` -> `order_status` (pos 3, type/Text), type-change `quantity` INTEGER->TEXT
    let drifted_live = vec![LiveTableSchema {
        schema: None,
        name: "orders".into(),
        columns: vec![
            LiveColumnSchema {
                name: "id".into(),
                database_type: "INTEGER".into(),
                data_type: "INTEGER".into(),
                base_type: "type/Integer".into(),
                is_nullable: false,
                position: 0,
            },
            LiveColumnSchema {
                name: "tenant_id".into(),
                database_type: "TEXT".into(),
                data_type: "TEXT".into(),
                base_type: "type/Text".into(),
                is_nullable: false,
                position: 1,
            },
            LiveColumnSchema {
                name: "email".into(),
                database_type: "TEXT".into(),
                data_type: "TEXT".into(),
                base_type: "type/Text".into(),
                is_nullable: false,
                position: 2,
            },
            LiveColumnSchema {
                name: "order_status".into(),
                database_type: "TEXT".into(),
                data_type: "TEXT".into(),
                base_type: "type/Text".into(),
                is_nullable: true,
                position: 3,
            },
            LiveColumnSchema {
                name: "quantity".into(),
                database_type: "TEXT".into(),
                data_type: "TEXT".into(),
                base_type: "type/Text".into(),
                is_nullable: false,
                position: 5,
            },
            LiveColumnSchema {
                name: "created_at".into(),
                database_type: "TEXT".into(),
                data_type: "TEXT".into(),
                base_type: "type/Text".into(),
                is_nullable: false,
                position: 6,
            },
        ],
    }];

    let drift = detect_schema_drift_from_snapshot(
        &catalog,
        db.id,
        &drifted_live,
        None,
        &SchemaDriftOptions::default(),
    )
    .expect("drift");
    assert!(drift.has_drift);
    assert!(drift.has_breaking_drift);
    assert_eq!(drift.dropped_columns, 1);
    assert_eq!(drift.renamed_columns, 1);
    assert_eq!(drift.type_changed_columns, 1);
    assert!(
        drift
            .changes
            .iter()
            .any(|c| c.kind == DriftKind::ColumnDropped
                && c.column_name.as_deref() == Some("revenue"))
    );
    assert!(drift
        .changes
        .iter()
        .any(|c| c.kind == DriftKind::ColumnRenamed
            && c.column_name.as_deref() == Some("status")
            && c.renamed_to.as_deref() == Some("order_status")
            && c.rename_confidence.as_deref() == Some("high")));
    assert!(drift
        .changes
        .iter()
        .any(|c| c.kind == DriftKind::ColumnTypeChanged
            && c.column_name.as_deref() == Some("quantity")
            && c.severity == DriftSeverity::Breaking));
    assert_eq!(drift.broken_assets.segments.len(), 1);
    assert_eq!(drift.broken_assets.metrics.len(), 1);
    assert_eq!(drift.broken_assets.cards.len(), 1);
    assert_eq!(drift.broken_assets.dashboards.len(), 1);
    assert_eq!(drift.broken_assets.alerts.len(), 1);

    // 2. Live column data-quality profiling + assertions (pass & fail) + freshness lag + duplicate keys
    let ref_unix = metabase_rs_core::parse_iso_to_unix_secs("2026-12-10T12:00:00Z").expect("ts");
    let prof = profile_table_with_driver(
        &catalog,
        &engine,
        None,
        orders_tbl_id,
        &TableProfileRequest {
            columns: None,
            freshness_column: Some("created_at".into()),
            reference_now_unix: Some(ref_unix),
            key_columns: Some(vec!["email".into()]),
            include_top_values: true,
            assertions: vec![
                DataQualityAssertion::NotNull {
                    name: None,
                    column: "revenue".into(),
                    max_null_pct: None,
                },
                DataQualityAssertion::NotNull {
                    name: None,
                    column: "quantity".into(),
                    max_null_pct: None,
                },
                DataQualityAssertion::Unique {
                    name: None,
                    columns: vec!["email".into()],
                },
                DataQualityAssertion::Unique {
                    name: None,
                    columns: vec!["id".into()],
                },
                DataQualityAssertion::AcceptedValues {
                    name: None,
                    column: "status".into(),
                    values: vec!["paid".into(), "refunded".into()],
                    allow_null: false,
                },
                DataQualityAssertion::RowCountBetween {
                    name: None,
                    min: Some(1),
                    max: Some(10),
                },
                DataQualityAssertion::FreshnessMaxLagSecs {
                    name: None,
                    column: Some("created_at".into()),
                    max_lag_secs: 7200,
                },
            ],
        },
    )
    .expect("profile");
    assert_eq!(prof.row_count, 4);
    assert_eq!(prof.freshness.as_ref().and_then(|f| f.lag_secs), Some(3600));
    assert_eq!(
        prof.duplicate_keys.as_ref().map(|d| d.duplicate_key_groups),
        Some(1)
    );
    assert_eq!(prof.assertions_passed, 4);
    assert_eq!(prof.assertions_failed, 3);
    assert!(!prof.all_assertions_passed);

    // 3. Sandboxed + PII-masked user only profiles their tenant (`acme` = 3 rows) with masked emails
    let grp = catalog.create_group("Acme Analysts").expect("grp");
    let alice = catalog
        .create_user("alice@acme.io", "Alice", "A", "pw123", false)
        .expect("u");
    catalog.add_user_to_group(alice.id, grp.id).expect("mem");
    catalog
        .set_user_attribute(alice.id, "tenant_id", "acme")
        .expect("attr");
    catalog
        .set_table_permission(grp.id, db.id, "orders", PermissionLevel::Read)
        .expect("perm");
    catalog
        .set_table_sandbox(&TableSandboxPolicy {
            group_id: grp.id,
            database_id: db.id,
            table_name: "orders".into(),
            column_name: "tenant_id".into(),
            attribute_key: "tenant_id".into(),
            allowed_fields: Some(vec![
                "id".into(),
                "tenant_id".into(),
                "email".into(),
                "status".into(),
            ]),
        })
        .expect("sb");
    catalog
        .set_column_masking_policy(&ColumnMaskingPolicy {
            group_id: grp.id,
            database_id: db.id,
            table_name: "orders".into(),
            column_name: "email".into(),
            strategy: MaskingStrategy::EmailMask,
            salt: None,
        })
        .expect("mask");
    let alice = catalog.get_user(alice.id).expect("reload");

    let sb_prof = profile_table_with_driver(
        &catalog,
        &engine,
        Some(&alice),
        orders_tbl_id,
        &TableProfileRequest::default(),
    )
    .expect("sb prof");
    assert!(sb_prof.sandboxed);
    assert_eq!(sb_prof.row_count, 3);
    let email_col = sb_prof
        .columns
        .iter()
        .find(|c| c.column_name == "email")
        .expect("email");
    assert!(email_col.masked);
    let serialized = serde_json::to_string(&sb_prof).expect("ser");
    assert!(!serialized.contains("alice@acme.io"));
    assert!(!serialized.contains("globex"));
    assert!(serialized.contains("a***@acme.io"));

    // Requesting disallowed column `revenue` MUST be blocked with Forbidden!
    let denied = profile_table_with_driver(
        &catalog,
        &engine,
        Some(&alice),
        orders_tbl_id,
        &TableProfileRequest {
            columns: Some(vec!["revenue".into()]),
            ..Default::default()
        },
    );
    assert!(matches!(denied, Err(QueryError::Forbidden(_))));
}
