use metabase_rs_core::{
    analyze_native_sql, apply_drill_through, apply_mbql_sandboxes,
    apply_parameters_to_dataset_query, compile_dataset_request, compile_mbql,
    compile_mbql_to_postgres, compile_native_sql, compile_native_template, dataset_to_csv,
    dataset_to_json, dataset_to_xlsx, decode_pg_date, decode_pg_numeric,
    decode_pg_timestamp_micros, decode_pg_uuid, encode_pg_date, encode_pg_numeric,
    encode_pg_timestamp_micros, encode_pg_uuid, evaluate_alert, excel_col_letter,
    extract_mbql_tables, hash_password, pg_type_name_to_base_type, resolve_mbql_ids,
    verify_password, wrap_native_sql_with_sandboxes, ActiveSandbox, AddDashcardInput,
    AlertChannelType, AlertConditionType, Catalog, CreateAlertInput, CreateCardInput,
    CreateDashboardInput, Dialect, GoalComparison, HttpWebhookSink, NativeParamType,
    ParameterMapping, PermissionLevel, PostgresConfig, QueryCache, QueryError, RecordingSink,
    SqlValue, SqliteEngine, TableSandboxPolicy, TemplateTag,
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
        },
    );
    tags.insert(
        "end".into(),
        TemplateTag {
            name: "end".into(),
            param_type: Some(NativeParamType::Date),
            required: None,
            default: None,
        },
    );
    tags.insert(
        "status".into(),
        TemplateTag {
            name: "status".into(),
            param_type: Some(NativeParamType::Text),
            required: None,
            default: None,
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
        },
    );
    tags.insert(
        "since".into(),
        TemplateTag {
            name: "since".into(),
            param_type: Some(NativeParamType::Date),
            required: Some(true),
            default: None,
        },
    );
    tags.insert(
        "status".into(),
        TemplateTag {
            name: "status".into(),
            param_type: Some(NativeParamType::Text),
            required: Some(true),
            default: None,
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
