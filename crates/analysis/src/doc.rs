//! A small document model for reports: headings, paragraphs, KPI tiles,
//! tables, charts and finding boxes. The executive summary is built once as a
//! [`Doc`] and rendered to HTML, Markdown and PDF ([`crate::pdf`]); the full
//! report uses it for its PDF.

use crate::findings::Severity;
use std::fmt::Write as _;

/// Colour role of a KPI value or delta.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Normal,
    Good,
    Bad,
    Accent,
    Sev(Severity),
}

/// A run of text.
#[derive(Debug, Clone, PartialEq)]
pub struct Span {
    pub text: String,
    pub bold: bool,
    pub muted: bool,
}

impl Span {
    pub fn plain(t: impl Into<String>) -> Self {
        Span { text: t.into(), bold: false, muted: false }
    }
    pub fn bold(t: impl Into<String>) -> Self {
        Span { text: t.into(), bold: true, muted: false }
    }
    pub fn muted(t: impl Into<String>) -> Self {
        Span { text: t.into(), bold: false, muted: true }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Kpi {
    pub value: String,
    pub label: String,
    pub tone: Tone,
    /// "▼ 3.2 points since 2026-11-20", coloured by its own tone.
    pub delta: Option<(String, Tone)>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Cell {
    pub badge: Option<Severity>,
    pub spans: Vec<Span>,
}

impl Cell {
    pub fn text(t: impl Into<String>) -> Self {
        Cell { badge: None, spans: vec![Span::plain(t)] }
    }
    pub fn spans(spans: Vec<Span>) -> Self {
        Cell { badge: None, spans }
    }
    pub fn sev(s: Severity) -> Self {
        Cell { badge: Some(s), spans: Vec::new() }
    }
    pub fn plain_text(&self) -> String {
        let mut t: String = self.badge.map(|s| sev_str(s).to_string()).unwrap_or_default();
        for s in &self.spans {
            if !t.is_empty() && !s.text.starts_with(' ') && !t.ends_with(' ') {
                t.push(' ');
            }
            t.push_str(&s.text);
        }
        t
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Col {
    pub title: String,
    pub numeric: bool,
}

impl Col {
    pub fn text(t: &str) -> Self {
        Col { title: t.into(), numeric: false }
    }
    pub fn num(t: &str) -> Self {
        Col { title: t.into(), numeric: true }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Table {
    pub cols: Vec<Col>,
    pub rows: Vec<Vec<Cell>>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Block {
    Heading(String),
    Subheading(String),
    Para(Vec<Span>),
    Kpis(Vec<Kpi>),
    Table(Table),
    /// Horizontal bars: (label, value).
    Bars { bars: Vec<(String, f64)>, unit: String },
    /// Trend line: (label, value), oldest first.
    Line { points: Vec<(String, f64)>, unit: String },
    /// Numbered list of paragraphs.
    Steps(Vec<Vec<Span>>),
    Finding {
        severity: Severity,
        title: String,
        /// (bold lead-in, text).
        paras: Vec<(Option<String>, String)>,
        note: Option<String>,
        items: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Doc {
    pub title: String,
    pub subtitle: String,
    pub blocks: Vec<Block>,
    /// Small print after the last block.
    pub footnote: Option<String>,
}

pub(crate) fn sev_str(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
    }
}

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

fn tone_class(t: Tone) -> &'static str {
    match t {
        Tone::Normal => "",
        Tone::Good => "good",
        Tone::Bad => "bad",
        Tone::Accent => "accent",
        Tone::Sev(s) => sev_str(s),
    }
}

fn spans_html(spans: &[Span]) -> String {
    let mut h = String::new();
    for s in spans {
        match (s.bold, s.muted) {
            (true, _) => {
                let _ = write!(h, "<b>{}</b>", esc(&s.text));
            }
            (false, true) => {
                let _ = write!(h, "<span class=\"muted\">{}</span>", esc(&s.text));
            }
            _ => h.push_str(&esc(&s.text)),
        }
    }
    h
}

/// Extra rules for the executive summary on top of the report stylesheet.
const DOC_CSS: &str = ".kpi .delta{display:block;font-size:12px;margin-top:2px}.good{color:#2e7d32!important}.bad{color:var(--crit)!important}\
.accent{color:var(--accent)!important}b.critical{color:var(--crit)}b.high{color:var(--high)}b.medium{color:var(--med)}b.low{color:var(--low)}\
ol.steps{padding-left:22px}ol.steps li{margin:6px 0}.foot{margin-top:28px;font-size:12px}";

/// Self-contained HTML (no scripts, no remote loads).
/// Blocks without the page around them (for embedding in another document).
pub(crate) fn blocks_html(blocks: &[Block]) -> String {
    let mut h = String::with_capacity(16 << 10);
    for b in blocks {
        match b {
            Block::Heading(t) => {
                let _ = write!(h, "<h2>{}</h2>", esc(t));
            }
            Block::Subheading(t) => {
                let _ = write!(h, "<h3>{}</h3>", esc(t));
            }
            Block::Para(s) => {
                let _ = write!(h, "<p>{}</p>", spans_html(s));
            }
            Block::Kpis(ks) => {
                h.push_str("<div class=\"kpis\">");
                for k in ks {
                    let cls = tone_class(k.tone);
                    let _ = write!(h, "<div class=\"kpi\"><b class=\"{cls}\">{}</b><span>{}</span>", esc(&k.value), esc(&k.label));
                    if let Some((t, tone)) = &k.delta {
                        let _ = write!(h, "<span class=\"delta {}\">{}</span>", tone_class(*tone), esc(t));
                    }
                    h.push_str("</div>");
                }
                h.push_str("</div>");
            }
            Block::Table(t) => {
                h.push_str("<table><thead><tr>");
                for c in &t.cols {
                    let _ = write!(h, "<th{}>{}</th>", if c.numeric { " class=\"n\"" } else { "" }, esc(&c.title));
                }
                h.push_str("</tr></thead><tbody>");
                for r in &t.rows {
                    h.push_str("<tr>");
                    for (i, c) in r.iter().enumerate() {
                        let n = t.cols.get(i).is_some_and(|c| c.numeric);
                        let _ = write!(h, "<td{}>", if n { " class=\"n\"" } else { "" });
                        if let Some(s) = c.badge {
                            let s = sev_str(s);
                            let _ = write!(h, "<span class=\"sev {s}\">{s}</span>");
                            if !c.spans.is_empty() {
                                h.push(' ');
                            }
                        }
                        h.push_str(&spans_html(&c.spans));
                        h.push_str("</td>");
                    }
                    h.push_str("</tr>");
                }
                h.push_str("</tbody></table>");
            }
            Block::Bars { bars, unit } => h.push_str(&crate::report::bar_chart(bars, unit)),
            Block::Line { points, unit } => h.push_str(&crate::report::line_chart(points, unit)),
            Block::Steps(steps) => {
                h.push_str("<ol class=\"steps\">");
                for s in steps {
                    let _ = write!(h, "<li>{}</li>", spans_html(s));
                }
                h.push_str("</ol>");
            }
            Block::Finding { severity, title, paras, note, items } => {
                let s = sev_str(*severity);
                let _ = write!(h, "<div class=\"finding\"><h3><span class=\"sev {s}\">{s}</span> {}</h3>", esc(title));
                for (lead, text) in paras {
                    match lead {
                        Some(l) => {
                            let _ = write!(h, "<p><b>{}</b> {}</p>", esc(l), esc(text));
                        }
                        None => {
                            let _ = write!(h, "<p>{}</p>", esc(text));
                        }
                    }
                }
                if let Some(n) = note {
                    let _ = write!(h, "<p class=\"muted\">{}</p>", esc(n));
                }
                if !items.is_empty() {
                    let _ = write!(h, "<div class=\"items\">{}</div>", esc(&items.join("\n")));
                }
                h.push_str("</div>");
            }
        }
    }
    h
}

pub fn to_html(d: &Doc) -> String {
    let mut h = String::with_capacity(32 << 10);
    let _ = write!(
        h,
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">\
         <title>{}</title><style>{}{DOC_CSS}</style></head><body><main>",
        esc(&d.title),
        crate::report::CSS
    );
    let _ = write!(h, "<h1>{}</h1><p class=\"muted\">{}</p>", esc(&d.title), esc(&d.subtitle));
    h.push_str(&blocks_html(&d.blocks));
    if let Some(f) = &d.footnote {
        let _ = write!(h, "<p class=\"muted foot\">{}</p>", esc(f));
    }
    h.push_str("</main></body></html>");
    h
}

/// A Markdown table cell: no column breaks, newlines or raw HTML.
fn md(s: &str) -> String {
    crate::report::md_escape(s)
}

fn spans_md(spans: &[Span]) -> String {
    let mut m = String::new();
    for s in spans {
        let t = md(&s.text);
        if s.bold && !t.trim().is_empty() {
            // Keep the spaces outside the markers.
            let lead = &t[..t.len() - t.trim_start().len()];
            let trail = &t[t.trim_end().len()..];
            let _ = write!(m, "{lead}**{}**{trail}", t.trim());
        } else if s.muted && !t.trim().is_empty() {
            let lead = &t[..t.len() - t.trim_start().len()];
            let trail = &t[t.trim_end().len()..];
            let _ = write!(m, "{lead}_{}_{trail}", t.trim());
        } else {
            m.push_str(&t);
        }
    }
    m
}

/// Blocks without the page around them (for embedding in another document).
pub(crate) fn blocks_md(blocks: &[Block]) -> String {
    let mut m = String::with_capacity(8 << 10);
    for b in blocks {
        match b {
            Block::Heading(t) => {
                let _ = writeln!(m, "## {}\n", md(t));
            }
            Block::Subheading(t) => {
                let _ = writeln!(m, "### {}\n", md(t));
            }
            Block::Para(s) => {
                let _ = writeln!(m, "{}\n", spans_md(s));
            }
            Block::Kpis(ks) => {
                for k in ks {
                    let _ = write!(m, "- **{}** {}", md(&k.value), md(&k.label));
                    if let Some((t, _)) = &k.delta {
                        let _ = write!(m, " ({})", md(t));
                    }
                    m.push('\n');
                }
                m.push('\n');
            }
            Block::Table(t) => {
                let head: Vec<String> = t.cols.iter().map(|c| md(&c.title)).collect();
                let rule: Vec<&str> = t.cols.iter().map(|c| if c.numeric { "---:" } else { "---" }).collect();
                let _ = writeln!(m, "| {} |\n|{}|", head.join(" | "), rule.join("|"));
                for r in &t.rows {
                    let cells: Vec<String> = r
                        .iter()
                        .map(|c| {
                            let mut s = c.badge.map(|b| sev_str(b).to_string()).unwrap_or_default();
                            let rest = spans_md(&c.spans);
                            if !s.is_empty() && !rest.is_empty() {
                                s.push(' ');
                            }
                            s + &rest
                        })
                        .collect();
                    let _ = writeln!(m, "| {} |", cells.join(" | "));
                }
                m.push('\n');
            }
            // Charts have no Markdown form; their numbers are in the tables.
            Block::Bars { .. } | Block::Line { .. } => {}
            Block::Steps(steps) => {
                for (i, s) in steps.iter().enumerate() {
                    let _ = writeln!(m, "{}. {}", i + 1, spans_md(s));
                }
                m.push('\n');
            }
            Block::Finding { severity, title, paras, note, items } => {
                let _ = writeln!(m, "### [{}] {}\n", sev_str(*severity).to_uppercase(), md(title));
                for (lead, text) in paras {
                    match lead {
                        Some(l) => {
                            let _ = writeln!(m, "**{}** {}\n", md(l), md(text));
                        }
                        None => {
                            let _ = writeln!(m, "{}\n", md(text));
                        }
                    }
                }
                if let Some(n) = note {
                    let _ = writeln!(m, "_{}_\n", md(n));
                }
                if !items.is_empty() {
                    let longest = items.iter().flat_map(|l| l.split(|c| c != '`').map(str::len)).max().unwrap_or(0);
                    let fence = "`".repeat(longest.max(2) + 1);
                    let _ = writeln!(m, "{fence}\n{}\n{fence}\n", items.join("\n"));
                }
            }
        }
    }
    m
}

pub fn to_markdown(d: &Doc) -> String {
    let mut m = String::new();
    let _ = writeln!(m, "# {}\n\n_{}_\n", md(&d.title), md(&d.subtitle));
    m.push_str(&blocks_md(&d.blocks));
    if let Some(f) = &d.footnote {
        let _ = writeln!(m, "_{}_", md(f));
    }
    m
}
