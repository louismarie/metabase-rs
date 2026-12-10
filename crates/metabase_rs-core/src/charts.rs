use crate::engine::DatasetResponse;
use crate::error::QueryError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::f64::consts::PI;

pub const DEFAULT_CHART_WIDTH: u32 = 680;
pub const DEFAULT_CHART_HEIGHT: u32 = 360;
pub const MIN_CHART_WIDTH: u32 = 200;
pub const MAX_CHART_WIDTH: u32 = 2400;
pub const MIN_CHART_HEIGHT: u32 = 120;
pub const MAX_CHART_HEIGHT: u32 = 1600;

const PALETTE: [&str; 10] = [
    "#3b82f6", // blue
    "#10b981", // emerald
    "#6366f1", // indigo
    "#f59e0b", // amber
    "#ec4899", // pink
    "#06b6d4", // cyan
    "#8b5cf6", // violet
    "#ef4444", // red
    "#14b8a6", // teal
    "#f97316", // orange
];

/// Supported server-side zero-CDN SVG chart types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChartType {
    Bar,
    Line,
    Area,
    Pie,
    Donut,
    KpiSparkline,
}

impl ChartType {
    pub fn from_str_chart(raw: &str) -> Result<Self, QueryError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "bar" | "row" | "column" => Ok(Self::Bar),
            "line" => Ok(Self::Line),
            "area" => Ok(Self::Area),
            "pie" => Ok(Self::Pie),
            "donut" | "doughnut" => Ok(Self::Donut),
            "kpi" | "sparkline" | "kpi_sparkline" | "kpi-sparkline" | "scalar" | "number" => {
                Ok(Self::KpiSparkline)
            }
            other => Err(QueryError::InvalidMbql(format!(
                "unsupported chart type '{other}': expected bar, line, area, pie, donut, or kpi_sparkline"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bar => "bar",
            Self::Line => "line",
            Self::Area => "area",
            Self::Pie => "pie",
            Self::Donut => "donut",
            Self::KpiSparkline => "kpi_sparkline",
        }
    }
}

/// Visual theme for rendered SVG charts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChartTheme {
    #[default]
    Light,
    Dark,
}

impl ChartTheme {
    pub fn from_str_theme(raw: &str) -> Result<Self, QueryError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "light" | "" => Ok(Self::Light),
            "dark" => Ok(Self::Dark),
            other => Err(QueryError::InvalidMbql(format!(
                "unsupported chart theme '{other}': expected light or dark"
            ))),
        }
    }

    fn colors(self) -> ThemeColors {
        match self {
            Self::Light => ThemeColors {
                bg: "#ffffff",
                border: "#e2e8f0",
                text: "#0f172a",
                muted: "#64748b",
                grid: "#e2e8f0",
                axis: "#94a3b8",
                badge_pos_bg: "#dcfce7",
                badge_pos_fg: "#166534",
                badge_neg_bg: "#fee2e2",
                badge_neg_fg: "#991b1b",
                badge_flat_bg: "#f1f5f9",
                badge_flat_fg: "#475569",
            },
            Self::Dark => ThemeColors {
                bg: "#0f172a",
                border: "#334155",
                text: "#f1f5f9",
                muted: "#94a3b8",
                grid: "#1e293b",
                axis: "#475569",
                badge_pos_bg: "#14532d",
                badge_pos_fg: "#86efac",
                badge_neg_bg: "#7f1d1d",
                badge_neg_fg: "#fca5a5",
                badge_flat_bg: "#1e293b",
                badge_flat_fg: "#cbd5e1",
            },
        }
    }
}

struct ThemeColors {
    bg: &'static str,
    border: &'static str,
    text: &'static str,
    muted: &'static str,
    grid: &'static str,
    axis: &'static str,
    badge_pos_bg: &'static str,
    badge_pos_fg: &'static str,
    badge_neg_bg: &'static str,
    badge_neg_fg: &'static str,
    badge_flat_bg: &'static str,
    badge_flat_fg: &'static str,
}

/// Configuration for server-side SVG chart generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChartOptions {
    pub chart_type: Option<ChartType>,
    pub title: Option<String>,
    pub width: u32,
    pub height: u32,
    pub theme: ChartTheme,
    pub x_column: Option<String>,
    pub y_column: Option<String>,
}

impl Default for ChartOptions {
    fn default() -> Self {
        Self {
            chart_type: None,
            title: None,
            width: DEFAULT_CHART_WIDTH,
            height: DEFAULT_CHART_HEIGHT,
            theme: ChartTheme::Light,
            x_column: None,
            y_column: None,
        }
    }
}

/// Escape XML special characters and strip invalid XML 1.0 control bytes so user-controlled
/// titles, column names, and cell values can never inject SVG markup or script handlers.
pub fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if c.is_control() && c != '\t' && c != '\n' && c != '\r' => {}
            c => out.push(c),
        }
    }
    out
}

/// Infer the most appropriate SVG `ChartType` from an optional saved-card `display` setting
/// and the shape of the `DatasetResponse`.
pub fn infer_chart_type(display: Option<&str>, dataset: &DatasetResponse) -> ChartType {
    if let Some(d) = display {
        if let Ok(parsed) = ChartType::from_str_chart(d) {
            return parsed;
        }
    }
    if dataset.data.rows.len() <= 1 && dataset.data.cols.len() <= 2 {
        return ChartType::KpiSparkline;
    }
    if let Some(first_col) = dataset.data.cols.first() {
        let bt = first_col.base_type.to_ascii_lowercase();
        if bt.contains("date") || bt.contains("time") {
            return ChartType::Line;
        }
    }
    ChartType::Bar
}

#[derive(Debug, Clone)]
struct SeriesPoint {
    label: String,
    value: f64,
}

/// Render a standalone, XSS-safe, zero-CDN SVG chart directly from any `DatasetResponse`.
pub fn render_dataset_svg(
    dataset: &DatasetResponse,
    opts: &ChartOptions,
) -> Result<String, QueryError> {
    let width = opts.width.clamp(MIN_CHART_WIDTH, MAX_CHART_WIDTH);
    let height = opts.height.clamp(MIN_CHART_HEIGHT, MAX_CHART_HEIGHT);
    let chart_type = opts
        .chart_type
        .unwrap_or_else(|| infer_chart_type(None, dataset));
    let theme = opts.theme.colors();

    let (x_label_name, y_label_name, points) =
        extract_series(dataset, opts.x_column.as_deref(), opts.y_column.as_deref());
    let title = opts
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| {
            if !y_label_name.is_empty() && !x_label_name.is_empty() && x_label_name != y_label_name
            {
                format!("{y_label_name} by {x_label_name}")
            } else if !y_label_name.is_empty() {
                y_label_name.clone()
            } else {
                "Query Results".to_string()
            }
        });

    let safe_title = escape_xml(&truncate_label(&title, 72));
    let mut svg = String::with_capacity(4096);
    svg.push_str(&format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {width} {height}\" \
         width=\"{width}\" height=\"{height}\" role=\"img\" aria-label=\"{safe_title}\" \
         data-chart-type=\"{}\">",
        chart_type.as_str()
    ));
    svg.push_str(&format!("<title>{safe_title}</title>"));
    svg.push_str(
        "<style>text{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;}</style>",
    );
    svg.push_str(&format!(
        "<rect x=\"0.5\" y=\"0.5\" width=\"{}\" height=\"{}\" rx=\"8\" fill=\"{}\" stroke=\"{}\" />",
        f64::from(width) - 1.0,
        f64::from(height) - 1.0,
        theme.bg,
        theme.border
    ));

    if points.is_empty() {
        render_empty_state(&mut svg, width, height, &safe_title, &theme);
        svg.push_str("</svg>");
        return Ok(svg);
    }

    match chart_type {
        ChartType::Bar => {
            render_title(&mut svg, &safe_title, &theme);
            render_bar_chart(&mut svg, width, height, &points, &y_label_name, &theme);
        }
        ChartType::Line => {
            render_title(&mut svg, &safe_title, &theme);
            render_line_or_area_chart(
                &mut svg,
                width,
                height,
                &points,
                &y_label_name,
                false,
                &theme,
            );
        }
        ChartType::Area => {
            render_title(&mut svg, &safe_title, &theme);
            render_line_or_area_chart(
                &mut svg,
                width,
                height,
                &points,
                &y_label_name,
                true,
                &theme,
            );
        }
        ChartType::Pie => {
            render_title(&mut svg, &safe_title, &theme);
            render_pie_or_donut(&mut svg, width, height, &points, false, &theme);
        }
        ChartType::Donut => {
            render_title(&mut svg, &safe_title, &theme);
            render_pie_or_donut(&mut svg, width, height, &points, true, &theme);
        }
        ChartType::KpiSparkline => {
            render_kpi_sparkline(&mut svg, width, height, &safe_title, &points, &theme);
        }
    }

    svg.push_str("</svg>");
    Ok(svg)
}

fn render_title(svg: &mut String, safe_title: &str, theme: &ThemeColors) {
    svg.push_str(&format!(
        "<text x=\"20\" y=\"28\" font-size=\"15\" font-weight=\"700\" fill=\"{}\">{safe_title}</text>",
        theme.text
    ));
}

fn render_empty_state(
    svg: &mut String,
    width: u32,
    height: u32,
    safe_title: &str,
    theme: &ThemeColors,
) {
    render_title(svg, safe_title, theme);
    let cx = f64::from(width) / 2.0;
    let cy = f64::from(height) / 2.0 + 8.0;
    svg.push_str(&format!(
        "<text x=\"{cx:.1}\" y=\"{cy:.1}\" text-anchor=\"middle\" font-size=\"14\" fill=\"{}\">No data available</text>",
        theme.muted
    ));
}

fn render_bar_chart(
    svg: &mut String,
    width: u32,
    height: u32,
    points: &[SeriesPoint],
    y_label: &str,
    theme: &ThemeColors,
) {
    let w = f64::from(width);
    let h = f64::from(height);
    let pad_l = 64.0;
    let pad_r = 22.0;
    let pad_t = 48.0;
    let pad_b = 54.0;
    let plot_w = (w - pad_l - pad_r).max(40.0);
    let plot_h = (h - pad_t - pad_b).max(40.0);

    let (min_val, max_val) = value_bounds_including_zero(points);
    let span = (max_val - min_val).max(1e-9);
    let y_of = |v: f64| pad_t + plot_h * (1.0 - (v - min_val) / span);
    let zero_y = y_of(0.0);

    render_y_grid(svg, pad_l, plot_w, pad_t, plot_h, min_val, max_val, theme);
    if !y_label.is_empty() {
        let safe_y = escape_xml(&truncate_label(y_label, 28));
        svg.push_str(&format!(
            "<text x=\"{:.1}\" y=\"28\" text-anchor=\"end\" font-size=\"11\" fill=\"{}\">{safe_y}</text>",
            w - pad_r,
            theme.muted
        ));
    }

    // Zero baseline
    svg.push_str(&format!(
        "<line x1=\"{pad_l:.1}\" y1=\"{zero_y:.1}\" x2=\"{:.1}\" y2=\"{zero_y:.1}\" stroke=\"{}\" stroke-width=\"1.2\" />",
        pad_l + plot_w,
        theme.axis
    ));

    let n = points.len().max(1);
    let slot = plot_w / (n as f64);
    let bar_w = (slot * 0.68).clamp(4.0, 64.0);
    let label_step = compute_label_step(n, plot_w, 66.0);

    for (idx, pt) in points.iter().enumerate() {
        let cx = pad_l + (idx as f64 + 0.5) * slot;
        let x = cx - bar_w / 2.0;
        let val_y = y_of(pt.value);
        let (rect_y, rect_h) = if pt.value >= 0.0 {
            (val_y, (zero_y - val_y).max(1.5))
        } else {
            (zero_y, (val_y - zero_y).max(1.5))
        };
        let fill = PALETTE[idx % PALETTE.len()];
        let safe_lbl = escape_xml(&pt.label);
        let formatted_val = format_number_compact(pt.value);
        svg.push_str(&format!(
            "<rect class=\"bar\" x=\"{x:.1}\" y=\"{rect_y:.1}\" width=\"{bar_w:.1}\" height=\"{rect_h:.1}\" rx=\"3\" fill=\"{fill}\"><title>{safe_lbl}: {formatted_val}</title></rect>"
        ));

        if n <= 16 {
            let val_text_y = if pt.value >= 0.0 {
                (rect_y - 5.0).max(pad_t + 10.0)
            } else {
                (rect_y + rect_h + 12.0).min(pad_t + plot_h + 12.0)
            };
            svg.push_str(&format!(
                "<text x=\"{cx:.1}\" y=\"{val_text_y:.1}\" text-anchor=\"middle\" font-size=\"10\" font-weight=\"600\" fill=\"{}\">{}</text>",
                theme.text,
                escape_xml(&formatted_val)
            ));
        }

        if idx % label_step == 0 {
            let short = escape_xml(&truncate_label(&pt.label, 14));
            svg.push_str(&format!(
                "<text x=\"{cx:.1}\" y=\"{:.1}\" text-anchor=\"middle\" font-size=\"11\" fill=\"{}\">{short}</text>",
                pad_t + plot_h + 22.0,
                theme.muted
            ));
        }
    }
}

fn render_line_or_area_chart(
    svg: &mut String,
    width: u32,
    height: u32,
    points: &[SeriesPoint],
    y_label: &str,
    filled_area: bool,
    theme: &ThemeColors,
) {
    let w = f64::from(width);
    let h = f64::from(height);
    let pad_l = 64.0;
    let pad_r = 24.0;
    let pad_t = 48.0;
    let pad_b = 54.0;
    let plot_w = (w - pad_l - pad_r).max(40.0);
    let plot_h = (h - pad_t - pad_b).max(40.0);

    let (min_val, max_val) = if filled_area {
        value_bounds_including_zero(points)
    } else {
        value_bounds_padded(points)
    };
    let span = (max_val - min_val).max(1e-9);
    let y_of = |v: f64| pad_t + plot_h * (1.0 - (v - min_val) / span);
    let base_y = if min_val <= 0.0 && max_val >= 0.0 {
        y_of(0.0)
    } else {
        pad_t + plot_h
    };

    render_y_grid(svg, pad_l, plot_w, pad_t, plot_h, min_val, max_val, theme);
    if !y_label.is_empty() {
        let safe_y = escape_xml(&truncate_label(y_label, 28));
        svg.push_str(&format!(
            "<text x=\"{:.1}\" y=\"28\" text-anchor=\"end\" font-size=\"11\" fill=\"{}\">{safe_y}</text>",
            w - pad_r,
            theme.muted
        ));
    }

    svg.push_str(&format!(
        "<line x1=\"{pad_l:.1}\" y1=\"{:.1}\" x2=\"{:.1}\" y2=\"{:.1}\" stroke=\"{}\" stroke-width=\"1.2\" />",
        pad_t + plot_h,
        pad_l + plot_w,
        pad_t + plot_h,
        theme.axis
    ));

    let n = points.len();
    let coords: Vec<(f64, f64)> = points
        .iter()
        .enumerate()
        .map(|(i, pt)| {
            let x = if n <= 1 {
                pad_l + plot_w / 2.0
            } else {
                pad_l + (i as f64) * plot_w / ((n - 1) as f64)
            };
            (x, y_of(pt.value))
        })
        .collect();

    let stroke = PALETTE[0];
    let poly_str: String = coords
        .iter()
        .map(|(x, y)| format!("{x:.1},{y:.1}"))
        .collect::<Vec<_>>()
        .join(" ");

    if filled_area && !coords.is_empty() {
        if let (Some(&(first_x, _)), Some(&(last_x, _))) = (coords.first(), coords.last()) {
            let area_pts = format!("{first_x:.1},{base_y:.1} {poly_str} {last_x:.1},{base_y:.1}");
            svg.push_str(&format!(
                "<polygon class=\"area\" points=\"{area_pts}\" fill=\"{stroke}\" fill-opacity=\"0.18\" />"
            ));
        }
    }

    if coords.len() >= 2 {
        svg.push_str(&format!(
            "<polyline class=\"series-line\" fill=\"none\" stroke=\"{stroke}\" stroke-width=\"2.5\" stroke-linejoin=\"round\" stroke-linecap=\"round\" points=\"{poly_str}\" />"
        ));
    }

    let label_step = compute_label_step(n, plot_w, 74.0);
    for (idx, ((x, y), pt)) in coords.iter().zip(points.iter()).enumerate() {
        let safe_lbl = escape_xml(&pt.label);
        let formatted_val = format_number_compact(pt.value);
        svg.push_str(&format!(
            "<circle class=\"point\" cx=\"{x:.1}\" cy=\"{y:.1}\" r=\"3.8\" fill=\"{stroke}\" stroke=\"{}\" stroke-width=\"1.5\"><title>{safe_lbl}: {formatted_val}</title></circle>",
            theme.bg
        ));
        if idx % label_step == 0 || idx == n.saturating_sub(1) {
            let short = escape_xml(&truncate_label(&pt.label, 12));
            svg.push_str(&format!(
                "<text x=\"{x:.1}\" y=\"{:.1}\" text-anchor=\"middle\" font-size=\"11\" fill=\"{}\">{short}</text>",
                pad_t + plot_h + 22.0,
                theme.muted
            ));
        }
    }
}

fn render_pie_or_donut(
    svg: &mut String,
    width: u32,
    height: u32,
    points: &[SeriesPoint],
    is_donut: bool,
    theme: &ThemeColors,
) {
    // Keep strictly positive slices; roll up tail beyond top 9 slices into "Other".
    let mut positive: Vec<SeriesPoint> = points
        .iter()
        .filter(|p| p.value.is_finite() && p.value > 0.0)
        .cloned()
        .collect();
    if positive.is_empty() {
        let cx = f64::from(width) / 2.0;
        let cy = f64::from(height) / 2.0 + 8.0;
        svg.push_str(&format!(
            "<text x=\"{cx:.1}\" y=\"{cy:.1}\" text-anchor=\"middle\" font-size=\"13\" fill=\"{}\">No positive values for pie chart</text>",
            theme.muted
        ));
        return;
    }

    if positive.len() > 10 {
        positive.sort_by(|a, b| b.value.total_cmp(&a.value));
        let other_sum: f64 = positive.iter().skip(9).map(|p| p.value).sum();
        positive.truncate(9);
        if other_sum > 0.0 {
            positive.push(SeriesPoint {
                label: "Other".to_string(),
                value: other_sum,
            });
        }
    }

    let total: f64 = positive.iter().map(|p| p.value).sum();
    if total <= 0.0 || !total.is_finite() {
        return;
    }

    let w = f64::from(width);
    let h = f64::from(height);
    let radius = ((h - 76.0).min(w * 0.42) / 2.0).max(28.0);
    let cx = (w * 0.30).max(radius + 24.0);
    let cy = 44.0 + (h - 56.0) / 2.0;

    if positive.len() == 1 {
        let only = &positive[0];
        let fill = PALETTE[0];
        let safe_lbl = escape_xml(&only.label);
        let val_str = format_number_compact(only.value);
        svg.push_str(&format!(
            "<circle class=\"slice\" cx=\"{cx:.1}\" cy=\"{cy:.1}\" r=\"{radius:.1}\" fill=\"{fill}\"><title>{safe_lbl}: {val_str} (100.0%)</title></circle>"
        ));
    } else {
        let mut angle = -PI / 2.0;
        for (idx, pt) in positive.iter().enumerate() {
            let frac = pt.value / total;
            let sweep = frac * 2.0 * PI;
            let end_angle = angle + sweep;
            let x1 = cx + radius * angle.cos();
            let y1 = cy + radius * angle.sin();
            let x2 = cx + radius * end_angle.cos();
            let y2 = cy + radius * end_angle.sin();
            let large_arc = if sweep > PI { 1 } else { 0 };
            let fill = PALETTE[idx % PALETTE.len()];
            let safe_lbl = escape_xml(&pt.label);
            let val_str = format_number_compact(pt.value);
            let pct = frac * 100.0;
            svg.push_str(&format!(
                "<path class=\"slice\" d=\"M {cx:.2} {cy:.2} L {x1:.2} {y1:.2} A {radius:.2} {radius:.2} 0 {large_arc} 1 {x2:.2} {y2:.2} Z\" fill=\"{fill}\" stroke=\"{}\" stroke-width=\"1.5\"><title>{safe_lbl}: {val_str} ({pct:.1}%)</title></path>",
                theme.bg
            ));
            angle = end_angle;
        }
    }

    if is_donut {
        let inner_r = radius * 0.56;
        svg.push_str(&format!(
            "<circle class=\"donut-hole\" cx=\"{cx:.1}\" cy=\"{cy:.1}\" r=\"{inner_r:.1}\" fill=\"{}\" />",
            theme.bg
        ));
        svg.push_str(&format!(
            "<text x=\"{cx:.1}\" y=\"{:.1}\" text-anchor=\"middle\" font-size=\"18\" font-weight=\"700\" fill=\"{}\">{}</text>",
            cy + 2.0,
            theme.text,
            escape_xml(&format_number_compact(total))
        ));
        svg.push_str(&format!(
            "<text x=\"{cx:.1}\" y=\"{:.1}\" text-anchor=\"middle\" font-size=\"10\" fill=\"{}\">TOTAL</text>",
            cy + 17.0,
            theme.muted
        ));
    }

    // Legend on the right
    let legend_x = (cx + radius + 28.0).min(w - 150.0);
    let legend_start_y = 62.0;
    let row_h = ((h - 80.0) / (positive.len().max(1) as f64)).clamp(18.0, 26.0);
    for (idx, pt) in positive.iter().enumerate() {
        let ly = legend_start_y + (idx as f64) * row_h;
        if ly > h - 14.0 {
            break;
        }
        let fill = PALETTE[idx % PALETTE.len()];
        let pct = (pt.value / total) * 100.0;
        let safe_lbl = escape_xml(&truncate_label(&pt.label, 18));
        let val_str = escape_xml(&format_number_compact(pt.value));
        svg.push_str(&format!(
            "<rect x=\"{legend_x:.1}\" y=\"{:.1}\" width=\"11\" height=\"11\" rx=\"2\" fill=\"{fill}\" />",
            ly - 9.0
        ));
        svg.push_str(&format!(
            "<text x=\"{:.1}\" y=\"{ly:.1}\" font-size=\"11\" fill=\"{}\">{safe_lbl} — {val_str} ({pct:.1}%)</text>",
            legend_x + 17.0,
            theme.text
        ));
    }
}

fn render_kpi_sparkline(
    svg: &mut String,
    width: u32,
    height: u32,
    safe_title: &str,
    points: &[SeriesPoint],
    theme: &ThemeColors,
) {
    let w = f64::from(width);
    let h = f64::from(height);
    let latest = points.last().map(|p| p.value).unwrap_or(0.0);
    let first = points.first().map(|p| p.value).unwrap_or(latest);
    let headline = escape_xml(&format_number_compact(latest));

    svg.push_str(&format!(
        "<text x=\"24\" y=\"32\" font-size=\"13\" font-weight=\"600\" fill=\"{}\">{safe_title}</text>",
        theme.muted
    ));
    svg.push_str(&format!(
        "<text class=\"kpi-value\" x=\"24\" y=\"76\" font-size=\"36\" font-weight=\"800\" fill=\"{}\">{headline}</text>",
        theme.text
    ));

    if points.len() >= 2 {
        let delta = latest - first;
        let (pill_bg, pill_fg, delta_text) = if first.abs() > f64::EPSILON {
            let pct = (delta / first.abs()) * 100.0;
            if delta > 0.0 {
                (
                    theme.badge_pos_bg,
                    theme.badge_pos_fg,
                    format!("+{pct:.1}%"),
                )
            } else if delta < 0.0 {
                (theme.badge_neg_bg, theme.badge_neg_fg, format!("{pct:.1}%"))
            } else {
                (theme.badge_flat_bg, theme.badge_flat_fg, "0.0%".to_string())
            }
        } else {
            (
                theme.badge_flat_bg,
                theme.badge_flat_fg,
                format_number_compact(delta),
            )
        };
        let pill_x = (w - 114.0).max(160.0);
        svg.push_str(&format!(
            "<rect x=\"{pill_x:.1}\" y=\"48\" width=\"90\" height=\"24\" rx=\"12\" fill=\"{pill_bg}\" />"
        ));
        svg.push_str(&format!(
            "<text class=\"kpi-delta\" x=\"{:.1}\" y=\"64\" text-anchor=\"middle\" font-size=\"12\" font-weight=\"700\" fill=\"{pill_fg}\">{}</text>",
            pill_x + 45.0,
            escape_xml(&delta_text)
        ));
    }

    // Sparkline region in lower half
    let sp_l = 24.0;
    let sp_r = w - 24.0;
    let sp_t = 96.0_f64.min(h * 0.48);
    let sp_b = (h - 32.0).max(sp_t + 20.0);
    let sp_w = (sp_r - sp_l).max(40.0);
    let sp_h = (sp_b - sp_t).max(20.0);

    let (min_v, max_v) = value_bounds_padded(points);
    let span = (max_v - min_v).max(1e-9);
    let n = points.len();
    let coords: Vec<(f64, f64)> = points
        .iter()
        .enumerate()
        .map(|(i, pt)| {
            let x = if n <= 1 {
                sp_l + sp_w / 2.0
            } else {
                sp_l + (i as f64) * sp_w / ((n - 1) as f64)
            };
            let y = sp_t + sp_h * (1.0 - (pt.value - min_v) / span);
            (x, y)
        })
        .collect();

    let stroke = if latest >= first {
        PALETTE[1]
    } else {
        PALETTE[7]
    };

    if coords.len() >= 2 {
        let poly: String = coords
            .iter()
            .map(|(x, y)| format!("{x:.1},{y:.1}"))
            .collect::<Vec<_>>()
            .join(" ");
        if let (Some(&(fx, _)), Some(&(lx, _))) = (coords.first(), coords.last()) {
            svg.push_str(&format!(
                "<polygon class=\"sparkline-area\" points=\"{fx:.1},{sp_b:.1} {poly} {lx:.1},{sp_b:.1}\" fill=\"{stroke}\" fill-opacity=\"0.14\" />"
            ));
        }
        svg.push_str(&format!(
            "<polyline class=\"sparkline\" fill=\"none\" stroke=\"{stroke}\" stroke-width=\"2.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\" points=\"{poly}\" />"
        ));
    }
    if let Some(&(lx, ly)) = coords.last() {
        svg.push_str(&format!(
            "<circle cx=\"{lx:.1}\" cy=\"{ly:.1}\" r=\"4\" fill=\"{stroke}\" />"
        ));
    }

    let raw_min = points.iter().map(|p| p.value).fold(f64::INFINITY, f64::min);
    let raw_max = points
        .iter()
        .map(|p| p.value)
        .fold(f64::NEG_INFINITY, f64::max);
    svg.push_str(&format!(
        "<text x=\"24\" y=\"{:.1}\" font-size=\"11\" fill=\"{}\">Min: {}  |  Max: {}  |  Points: {}</text>",
        h - 10.0,
        theme.muted,
        escape_xml(&format_number_compact(raw_min)),
        escape_xml(&format_number_compact(raw_max)),
        points.len()
    ));
}

#[allow(clippy::too_many_arguments)]
fn render_y_grid(
    svg: &mut String,
    pad_l: f64,
    plot_w: f64,
    pad_t: f64,
    plot_h: f64,
    min_val: f64,
    max_val: f64,
    theme: &ThemeColors,
) {
    let ticks = 4usize;
    let span = (max_val - min_val).max(1e-9);
    for i in 0..=ticks {
        let frac = (i as f64) / (ticks as f64);
        let val = min_val + span * frac;
        let y = pad_t + plot_h * (1.0 - frac);
        svg.push_str(&format!(
            "<line x1=\"{pad_l:.1}\" y1=\"{y:.1}\" x2=\"{:.1}\" y2=\"{y:.1}\" stroke=\"{}\" stroke-dasharray=\"3,3\" />",
            pad_l + plot_w,
            theme.grid
        ));
        svg.push_str(&format!(
            "<text x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"end\" font-size=\"10\" fill=\"{}\">{}</text>",
            pad_l - 8.0,
            y + 3.5,
            theme.muted,
            escape_xml(&format_number_compact(val))
        ));
    }
}

fn extract_series(
    dataset: &DatasetResponse,
    x_column: Option<&str>,
    y_column: Option<&str>,
) -> (String, String, Vec<SeriesPoint>) {
    let cols = &dataset.data.cols;
    let rows = &dataset.data.rows;
    if cols.is_empty() || rows.is_empty() {
        return (String::new(), String::new(), Vec::new());
    }

    let find_col = |name: &str| -> Option<usize> {
        cols.iter().position(|c| {
            c.name.eq_ignore_ascii_case(name) || c.display_name.eq_ignore_ascii_case(name)
        })
    };

    let is_numeric_col = |idx: usize| -> bool {
        let bt_num = cols.get(idx).is_some_and(|c| {
            let b = c.base_type.to_ascii_lowercase();
            b.contains("integer")
                || b.contains("float")
                || b.contains("decimal")
                || b.contains("number")
        });
        if bt_num {
            return true;
        }
        rows.iter()
            .filter_map(|r| r.get(idx))
            .find(|v| !v.is_null())
            .is_some_and(|v| json_to_f64(v).is_some())
    };

    let y_idx = y_column
        .and_then(find_col)
        .or_else(|| (0..cols.len()).rev().find(|&i| is_numeric_col(i)))
        .unwrap_or(0);

    let x_idx = x_column
        .and_then(find_col)
        .or_else(|| (0..cols.len()).find(|&i| i != y_idx))
        .unwrap_or(y_idx);

    let x_name = cols
        .get(x_idx)
        .map(|c| c.display_name.clone())
        .unwrap_or_default();
    let y_name = cols
        .get(y_idx)
        .map(|c| c.display_name.clone())
        .unwrap_or_default();

    let mut points = Vec::with_capacity(rows.len());
    for (row_idx, row) in rows.iter().enumerate() {
        let Some(y_val) = row.get(y_idx).and_then(json_to_f64) else {
            continue;
        };
        if !y_val.is_finite() {
            continue;
        }
        let label = if x_idx == y_idx {
            format!("#{}", row_idx + 1)
        } else {
            row.get(x_idx)
                .map(json_to_label)
                .unwrap_or_else(|| format!("#{}", row_idx + 1))
        };
        points.push(SeriesPoint {
            label,
            value: y_val,
        });
    }

    (x_name, y_name, points)
}

fn json_to_f64(val: &Value) -> Option<f64> {
    match val {
        Value::Number(n) => n.as_f64().filter(|f| f.is_finite()),
        Value::String(s) => s.trim().parse::<f64>().ok().filter(|f| f.is_finite()),
        _ => None,
    }
}

fn json_to_label(val: &Value) -> String {
    match val {
        Value::Null => "(null)".to_string(),
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        other => other.to_string(),
    }
}

fn value_bounds_including_zero(points: &[SeriesPoint]) -> (f64, f64) {
    let mut min_v = 0.0_f64;
    let mut max_v = 0.0_f64;
    for pt in points {
        if pt.value < min_v {
            min_v = pt.value;
        }
        if pt.value > max_v {
            max_v = pt.value;
        }
    }
    if (max_v - min_v).abs() < f64::EPSILON {
        (0.0, 1.0)
    } else {
        (min_v, max_v)
    }
}

fn value_bounds_padded(points: &[SeriesPoint]) -> (f64, f64) {
    let mut min_v = f64::INFINITY;
    let mut max_v = f64::NEG_INFINITY;
    for pt in points {
        if pt.value < min_v {
            min_v = pt.value;
        }
        if pt.value > max_v {
            max_v = pt.value;
        }
    }
    if !min_v.is_finite() || !max_v.is_finite() {
        return (0.0, 1.0);
    }
    if (max_v - min_v).abs() < f64::EPSILON {
        let pad = (max_v.abs() * 0.1).max(1.0);
        (min_v - pad, max_v + pad)
    } else {
        let pad = (max_v - min_v) * 0.08;
        (min_v - pad, max_v + pad)
    }
}

fn compute_label_step(count: usize, plot_w: f64, min_px_per_label: f64) -> usize {
    let max_labels = ((plot_w / min_px_per_label).floor() as usize).max(1);
    if count <= max_labels {
        1
    } else {
        count.div_ceil(max_labels)
    }
}

fn truncate_label(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else {
        let take = max_chars.saturating_sub(3);
        let prefix: String = s.chars().take(take).collect();
        format!("{prefix}...")
    }
}

fn format_number_compact(v: f64) -> String {
    if !v.is_finite() {
        return "0".to_string();
    }
    let abs = v.abs();
    if abs >= 1_000_000_000.0 {
        format!("{:.2}B", v / 1_000_000_000.0)
    } else if abs >= 1_000_000.0 {
        format!("{:.2}M", v / 1_000_000.0)
    } else if abs >= 10_000.0 {
        format!("{:.1}k", v / 1_000.0)
    } else if (v - v.round()).abs() < 1e-6 {
        format!("{:.0}", v.round())
    } else {
        let s = format!("{v:.2}");
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{DatasetColumn, DatasetData, NativeForm};
    use proptest::prelude::*;
    use serde_json::json;

    fn sample_dataset() -> DatasetResponse {
        DatasetResponse {
            data: DatasetData {
                rows: vec![
                    vec![json!("EMEA"), json!(650.0)],
                    vec![json!("AMER"), json!(300.0)],
                    vec![json!("APAC"), json!(150.0)],
                ],
                cols: vec![
                    DatasetColumn {
                        name: "region".into(),
                        display_name: "Region".into(),
                        base_type: "type/Text".into(),
                        effective_type: "type/Text".into(),
                        source: "native".into(),
                    },
                    DatasetColumn {
                        name: "revenue".into(),
                        display_name: "Revenue".into(),
                        base_type: "type/Float".into(),
                        effective_type: "type/Float".into(),
                        source: "native".into(),
                    },
                ],
                native_form: NativeForm {
                    query: "SELECT region, revenue FROM orders".into(),
                    params: vec![],
                },
            },
            row_count: 3,
            status: "completed".into(),
            running_time: 1,
        }
    }

    #[test]
    fn renders_all_six_chart_types_cleanly() {
        let ds = sample_dataset();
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
                    title: Some("Revenue Overview".into()),
                    ..Default::default()
                },
            )
            .ok();
            let svg = svg.unwrap_or_default();
            assert!(svg.starts_with("<svg "));
            assert!(svg.ends_with("</svg>"));
            assert!(svg.contains(&format!("data-chart-type=\"{}\"", ct.as_str())));
            assert!(!svg.contains("<script"));
            assert!(!svg.contains("http://cdn"));
        }
    }

    #[test]
    fn escapes_xss_payloads_in_title_and_labels() {
        let mut ds = sample_dataset();
        ds.data.rows[0][0] = json!("<script>alert('xss')</script>\" onload=\"evil()");
        let svg = render_dataset_svg(
            &ds,
            &ChartOptions {
                chart_type: Some(ChartType::Bar),
                title: Some("<img src=x onerror=alert(1)> & 'quote'".into()),
                ..Default::default()
            },
        )
        .ok()
        .unwrap_or_default();
        assert!(!svg.contains("<script>"));
        assert!(!svg.contains("<img "));
        assert!(svg.contains("&lt;script&gt;"));
        assert!(svg.contains("&lt;img src=x onerror=alert(1)&gt;"));
    }

    proptest! {
        #[test]
        fn svg_renderer_never_panics_and_never_emits_raw_script(
            title in ".{0,80}",
            label in ".{0,60}",
            v1 in -1e9f64..1e9f64,
            v2 in -1e9f64..1e9f64,
        ) {
            let ds = DatasetResponse {
                data: DatasetData {
                    rows: vec![
                        vec![json!(label.clone()), json!(v1)],
                        vec![json!(format!("{label}_2")), json!(v2)],
                    ],
                    cols: vec![
                        DatasetColumn {
                            name: "k".into(),
                            display_name: "K".into(),
                            base_type: "type/Text".into(),
                            effective_type: "type/Text".into(),
                            source: "native".into(),
                        },
                        DatasetColumn {
                            name: "v".into(),
                            display_name: "V".into(),
                            base_type: "type/Float".into(),
                            effective_type: "type/Float".into(),
                            source: "native".into(),
                        },
                    ],
                    native_form: NativeForm { query: String::new(), params: vec![] },
                },
                row_count: 2,
                status: "completed".into(),
                running_time: 0,
            };
            for ct in [ChartType::Bar, ChartType::Line, ChartType::Area, ChartType::Pie, ChartType::Donut, ChartType::KpiSparkline] {
                let res = render_dataset_svg(&ds, &ChartOptions {
                    chart_type: Some(ct),
                    title: Some(title.clone()),
                    ..Default::default()
                });
                prop_assert!(res.is_ok());
                if let Ok(svg) = res {
                    prop_assert!(svg.starts_with("<svg "));
                    prop_assert!(svg.ends_with("</svg>"));
                    prop_assert!(!svg.to_ascii_lowercase().contains("<script"));
                }
            }
        }
    }
}
