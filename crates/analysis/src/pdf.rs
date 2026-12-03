//! PDF rendering of a [`Doc`]: A4 pages, subsets of Liberation Sans embedded
//! as CID fonts (so names in any Latin, Greek or Cyrillic script print as
//! collected), a ToUnicode map (text can be searched and copied), bookmarks
//! for each section and "page N of M" footers. Charts are vector graphics.

use crate::doc::{sev_str, Block, Cell, Doc, Kpi, Span, Table, Tone};
use crate::findings::Severity;
use pdf_writer::types::{CidFontType, FontFlags, LineCapStyle, LineJoinStyle, SystemInfo, UnicodeCmap};
use pdf_writer::{Content, Date, Filter, Finish, Name, Pdf, Rect, Ref, Str, TextStr};
use std::collections::{BTreeMap, HashMap};
use std::io::Write as _;
use std::sync::OnceLock;
use subsetter::GlyphRemapper;

static REGULAR: &[u8] = include_bytes!("../fonts/LiberationSans-Regular.ttf");
static BOLD: &[u8] = include_bytes!("../fonts/LiberationSans-Bold.ttf");

const PAGE_W: f32 = 595.28;
const PAGE_H: f32 = 841.89;
const ML: f32 = 48.0;
const MR: f32 = 48.0;
const MT: f32 = 54.0;
const MB: f32 = 58.0;
const CW: f32 = PAGE_W - ML - MR;

type Rgb = (f32, f32, f32);

const fn rgb(hex: u32) -> Rgb {
    (((hex >> 16) & 0xff) as f32 / 255.0, ((hex >> 8) & 0xff) as f32 / 255.0, (hex & 0xff) as f32 / 255.0)
}
const FG: Rgb = rgb(0x1d2330);
const MUTED: Rgb = rgb(0x5d6678);
const LINE: Rgb = rgb(0xd9dde5);
const PANEL: Rgb = rgb(0xf5f7fa);
const ACCENT: Rgb = rgb(0xa4502a);
const GOOD: Rgb = rgb(0x2e7d32);
const WHITE: Rgb = (1.0, 1.0, 1.0);

fn sev_color(s: Severity) -> Rgb {
    match s {
        Severity::Critical => rgb(0xb3261e),
        Severity::High => rgb(0xd0570f),
        Severity::Medium => rgb(0xa77a00),
        Severity::Low => rgb(0x3c6e9f),
    }
}

fn tone_color(t: Tone) -> Rgb {
    match t {
        Tone::Normal => FG,
        Tone::Good => GOOD,
        Tone::Bad => sev_color(Severity::Critical),
        Tone::Accent => ACCENT,
        Tone::Sev(s) => sev_color(s),
    }
}

/// A bundled font: character map and advance widths, read once.
struct Face {
    cmap: HashMap<char, u16>,
    advances: Vec<u16>,
    /// `head` bounding box (x min, y min, x max, y max), font units.
    bbox: [i16; 4],
    ascender: i16,
    descender: i16,
    cap_height: i16,
    data: &'static [u8],
    upem: f32,
    ps_name: &'static str,
}

fn faces() -> &'static [Face; 2] {
    static F: OnceLock<[Face; 2]> = OnceLock::new();
    F.get_or_init(|| {
        let load = |data: &'static [u8], ps_name| sfnt::read(data, ps_name).expect("bundled font parses");
        [load(REGULAR, "LiberationSans"), load(BOLD, "LiberationSans-Bold")]
    })
}

/// The few TrueType tables the renderer needs (`head`, `hhea`, `hmtx`,
/// `cmap` formats 4 and 12), read from the two fonts compiled in. Not a
/// general font parser.
mod sfnt {
    use super::Face;
    use std::collections::HashMap;

    fn u16_at(d: &[u8], o: usize) -> Option<u16> {
        Some(u16::from_be_bytes(d.get(o..o + 2)?.try_into().ok()?))
    }
    fn i16_at(d: &[u8], o: usize) -> Option<i16> {
        u16_at(d, o).map(|v| v as i16)
    }
    fn u32_at(d: &[u8], o: usize) -> Option<u32> {
        Some(u32::from_be_bytes(d.get(o..o + 4)?.try_into().ok()?))
    }

    fn table<'a>(d: &'a [u8], tag: &[u8; 4]) -> Option<&'a [u8]> {
        let n = u16_at(d, 4)? as usize;
        (0..n).find_map(|i| {
            let r = 12 + 16 * i;
            (d.get(r..r + 4)? == tag).then(|| {
                let (off, len) = (u32_at(d, r + 8)? as usize, u32_at(d, r + 12)? as usize);
                d.get(off..off + len)
            })?
        })
    }

    fn cmap(t: &[u8]) -> Option<HashMap<char, u16>> {
        let n = u16_at(t, 2)? as usize;
        let sub = |want: &[(u16, u16)]| {
            (0..n).find_map(|i| {
                let r = 4 + 8 * i;
                let key = (u16_at(t, r)?, u16_at(t, r + 2)?);
                want.contains(&key).then(|| t.get(u32_at(t, r + 4)? as usize..))?
            })
        };
        let mut m = HashMap::new();
        if let Some(s) = sub(&[(3, 10), (0, 4), (0, 6)]).filter(|s| u16_at(s, 0) == Some(12)) {
            for g in 0..u32_at(s, 12)? as usize {
                let r = 16 + 12 * g;
                let (start, end, gid) = (u32_at(s, r)?, u32_at(s, r + 4)?, u32_at(s, r + 8)?);
                for (k, cp) in (start..=end).enumerate() {
                    if let (Some(c), Ok(g)) = (char::from_u32(cp), u16::try_from(gid as usize + k)) {
                        m.insert(c, g);
                    }
                }
            }
            return Some(m);
        }
        let s = sub(&[(3, 1), (0, 3), (0, 1), (0, 0)]).filter(|s| u16_at(s, 0) == Some(4))?;
        let segs = u16_at(s, 6)? as usize / 2;
        let (ends, starts, deltas, ranges) = (14, 16 + 2 * segs, 16 + 4 * segs, 16 + 6 * segs);
        for i in 0..segs {
            let (end, start) = (u16_at(s, ends + 2 * i)?, u16_at(s, starts + 2 * i)?);
            let (delta, range) = (u16_at(s, deltas + 2 * i)?, u16_at(s, ranges + 2 * i)? as usize);
            for cp in start..=end {
                if cp == 0xFFFF {
                    break;
                }
                let gid = if range == 0 {
                    cp.wrapping_add(delta)
                } else {
                    let at = ranges + 2 * i + range + 2 * (cp - start) as usize;
                    match u16_at(s, at)? {
                        0 => 0,
                        g => g.wrapping_add(delta),
                    }
                };
                if let (Some(c), true) = (char::from_u32(cp.into()), gid != 0) {
                    m.insert(c, gid);
                }
            }
        }
        Some(m)
    }

    pub(super) fn read(d: &'static [u8], ps_name: &'static str) -> Option<Face> {
        let head = table(d, b"head")?;
        let upem = u16_at(head, 18)?;
        let bbox = [i16_at(head, 36)?, i16_at(head, 38)?, i16_at(head, 40)?, i16_at(head, 42)?];
        let hhea = table(d, b"hhea")?;
        let os2 = table(d, b"OS/2")?;
        // USE_TYPO_METRICS (fsSelection bit 7) picks the OS/2 typographic values.
        let typo = u16_at(os2, 62)? & (1 << 7) != 0;
        let (ascender, descender) = if typo { (i16_at(os2, 68)?, i16_at(os2, 70)?) } else { (i16_at(hhea, 4)?, i16_at(hhea, 6)?) };
        let cap_height = if u16_at(os2, 0)? >= 2 { i16_at(os2, 88)? } else { ascender };
        let glyphs = u16_at(table(d, b"maxp")?, 4)? as usize;
        let long = u16_at(hhea, 34)? as usize;
        let hmtx = table(d, b"hmtx")?;
        let mut advances = (0..long.min(glyphs)).map(|g| u16_at(hmtx, 4 * g)).collect::<Option<Vec<u16>>>()?;
        // Glyphs past numberOfHMetrics repeat the last advance.
        let last = *advances.last()?;
        advances.resize(glyphs, last);
        Some(Face {
            cmap: cmap(table(d, b"cmap")?)?,
            advances,
            bbox,
            ascender,
            descender,
            cap_height,
            data: d,
            upem: f32::from(upem),
            ps_name,
        })
    }
}

impl Face {
    fn glyph(&self, c: char) -> Option<u16> {
        self.cmap.get(&c).copied()
    }
    fn gid(&self, c: char) -> u16 {
        self.glyph(c).or_else(|| self.glyph('?')).unwrap_or(0)
    }
    fn advance(&self, gid: u16) -> f32 {
        f32::from(self.advances.get(gid as usize).copied().unwrap_or(0)) / self.upem
    }
    fn width(&self, text: &str, size: f32) -> f32 {
        text.chars().filter(|c| !c.is_control()).map(|c| self.advance(self.gid(c))).sum::<f32>() * size
    }
}

fn width(bold: bool, text: &str, size: f32) -> f32 {
    faces()[bold as usize].width(text, size)
}

/// Glyphs used by the document, per font.
#[derive(Default)]
struct Used {
    remap: GlyphRemapper,
    /// New glyph id → (character, advance in 1/1000 em).
    glyphs: BTreeMap<u16, (char, f32)>,
}

/// A piece of a wrapped line: text drawn at `x` (relative to the line start).
#[derive(Debug, Clone)]
struct Run {
    x: f32,
    text: String,
    bold: bool,
    color: Rgb,
}

struct Layout<'d> {
    doc: &'d Doc,
    pages: Vec<Content>,
    /// Top of the free space on the current page (PDF coordinates).
    y: f32,
    used: [Used; 2],
    /// Bookmarks: (title, page index, y).
    marks: Vec<(String, usize, f32)>,
}

const BODY: f32 = 9.5;
const SMALL: f32 = 8.0;

impl<'d> Layout<'d> {
    fn new(doc: &'d Doc) -> Self {
        let mut l = Layout { doc, pages: Vec::new(), y: 0.0, used: Default::default(), marks: Vec::new() };
        l.new_page();
        l
    }

    fn new_page(&mut self) {
        self.pages.push(Content::new());
        self.y = PAGE_H - MT;
    }

    /// Start a new page unless `h` points fit.
    fn need(&mut self, h: f32) {
        if self.y - h < MB {
            self.new_page();
        }
    }

    fn c(&mut self) -> &mut Content {
        self.pages.last_mut().expect("a page")
    }

    fn encode(&mut self, bold: bool, text: &str) -> Vec<u8> {
        let f = &faces()[bold as usize];
        let u = &mut self.used[bold as usize];
        let mut out = Vec::with_capacity(text.len() * 2);
        for ch in text.chars().filter(|c| !c.is_control()) {
            let gid = f.gid(ch);
            let new = u.remap.remap(gid);
            let shown = if f.glyph(ch).is_some() { ch } else { '?' };
            u.glyphs.entry(new).or_insert((shown, f.advance(gid) * 1000.0));
            out.extend_from_slice(&new.to_be_bytes());
        }
        out
    }

    fn text(&mut self, x: f32, baseline: f32, size: f32, bold: bool, color: Rgb, text: &str) {
        if text.is_empty() {
            return;
        }
        let bytes = self.encode(bold, text);
        let font = if bold { Name(b"F2") } else { Name(b"F1") };
        let c = self.c();
        c.begin_text();
        c.set_font(font, size);
        c.set_fill_rgb(color.0, color.1, color.2);
        c.set_text_matrix([1.0, 0.0, 0.0, 1.0, x, baseline]);
        c.show(Str(&bytes));
        c.end_text();
    }

    fn fill_rect(&mut self, x: f32, y: f32, w: f32, h: f32, color: Rgb) {
        let c = self.c();
        c.set_fill_rgb(color.0, color.1, color.2);
        c.rect(x, y, w, h);
        c.fill_nonzero();
    }

    fn hline(&mut self, x: f32, y: f32, w: f32, color: Rgb, width: f32) {
        let c = self.c();
        c.set_stroke_rgb(color.0, color.1, color.2);
        c.set_line_width(width);
        c.move_to(x, y);
        c.line_to(x + w, y);
        c.stroke();
    }

    /// A severity badge with its left edge at `x`; returns its width.
    fn badge(&mut self, x: f32, baseline: f32, s: Severity) -> f32 {
        let label = sev_str(s).to_uppercase();
        let size = 6.5;
        let w = width(true, &label, size) + 8.0;
        self.fill_rect(x, baseline - 2.2, w, size + 3.6, sev_color(s));
        self.text(x + 4.0, baseline, size, true, WHITE, &label);
        w
    }

    fn draw_runs(&mut self, x: f32, baseline: f32, size: f32, runs: &[Run]) {
        for r in runs {
            self.text(x + r.x, baseline, size, r.bold, r.color, &r.text);
        }
    }

    /// Wrapped paragraph at `x`, `w` wide; page breaks between lines.
    fn para(&mut self, x: f32, w: f32, size: f32, spans: &[Span], color: Rgb) {
        let lh = size * 1.42;
        for line in wrap(spans, w, size, 0.0, color) {
            self.need(lh);
            let base = self.y - size * 0.95;
            self.draw_runs(x, base, size, &line);
            self.y -= lh;
        }
    }

    fn heading(&mut self, t: &str, next: Option<&Block>) {
        self.need(14.0 * 1.4 + 30.0 + min_height(next));
        self.y -= 16.0;
        let page = self.pages.len() - 1;
        self.marks.push((t.to_string(), page, self.y + 4.0));
        let lines = wrap(&[Span::bold(t)], CW, 14.0, 0.0, FG);
        for line in lines {
            self.draw_runs(ML, self.y - 13.0, 14.0, &line);
            self.y -= 14.0 * 1.3;
        }
        self.y -= 2.0;
        self.hline(ML, self.y, CW, LINE, 1.2);
        self.y -= 10.0;
    }

    fn subheading(&mut self, t: &str, next: Option<&Block>) {
        self.need(11.0 * 1.4 + 12.0 + min_height(next));
        self.y -= 6.0;
        self.para(ML, CW, 11.0, &[Span::bold(t)], FG);
        self.y -= 2.0;
    }

    fn kpis(&mut self, ks: &[Kpi]) {
        let gap = 10.0;
        for row in ks.chunks(4) {
            let n = row.len() as f32;
            let tw = (CW - gap * (n - 1.0)) / n;
            let pad = 9.0;
            let inner = tw - 2.0 * pad;
            let layouts: Vec<(Lines, Lines)> = row
                .iter()
                .map(|k| {
                    let label = wrap(&[Span::muted(&k.label)], inner, SMALL, 0.0, MUTED);
                    let delta = k.delta.as_ref().map(|(t, tone)| wrap(&[Span::plain(t)], inner, SMALL, 0.0, tone_color(*tone))).unwrap_or_default();
                    (label, delta)
                })
                .collect();
            let lh = SMALL * 1.3;
            let h = layouts.iter().map(|(l, d)| 2.0 * pad + 20.0 + (l.len() + d.len()) as f32 * lh).fold(0.0f32, f32::max);
            self.need(h + 6.0);
            let top = self.y;
            for (i, (k, (label, delta))) in row.iter().zip(layouts).enumerate() {
                let x = ML + i as f32 * (tw + gap);
                self.fill_rect(x, top - h, tw, h, PANEL);
                {
                    let c = self.c();
                    c.set_stroke_rgb(LINE.0, LINE.1, LINE.2);
                    c.set_line_width(0.6);
                    c.rect(x, top - h, tw, h);
                    c.stroke();
                }
                let mut y = top - pad - 16.0;
                let vsize = if k.value.chars().count() <= 2 { 22.0 } else { 17.0 };
                self.text(x + pad, y, vsize, true, tone_color(k.tone), &k.value);
                y -= 6.0 + lh * 0.8;
                for l in label.iter().chain(delta.iter()) {
                    self.draw_runs(x + pad, y, SMALL, l);
                    y -= lh;
                }
            }
            self.y = top - h - gap;
        }
    }

    fn table(&mut self, t: &Table) {
        let pad = 4.5;
        let size = 8.6;
        let hsize = 7.0;
        let lh = size * 1.35;
        let widths = col_widths(t, size, hsize, pad);
        let header_h = hsize * 1.3 + 2.0 * pad;
        let draw_header = |l: &mut Layout| {
            let mut x = ML;
            for (c, w) in t.cols.iter().zip(&widths) {
                let title = c.title.to_uppercase();
                let tx = if c.numeric { x + w - pad - width(true, &title, hsize) } else { x + pad };
                l.text(tx, l.y - pad - hsize, hsize, true, MUTED, &title);
                x += w;
            }
            l.y -= header_h;
            l.hline(ML, l.y, CW, LINE, 0.9);
        };
        self.need(header_h + lh + 2.0 * pad);
        draw_header(self);
        for row in &t.rows {
            // Lay out each cell: (badge, lines).
            let cells: Vec<(Option<Severity>, Vec<Vec<Run>>)> = row
                .iter()
                .zip(&widths)
                .map(|(c, w)| {
                    let indent = c.badge.map_or(0.0, |s| width(true, &sev_str(s).to_uppercase(), 6.5) + 12.0);
                    let lines = if c.spans.is_empty() { vec![Vec::new()] } else { wrap(&c.spans, w - 2.0 * pad, size, indent, FG) };
                    (c.badge, lines)
                })
                .collect();
            let n = cells.iter().map(|c| c.1.len()).max().unwrap_or(1).max(1);
            let h = n as f32 * lh + 2.0 * pad;
            if self.y - h < MB {
                self.new_page();
                draw_header(self);
            }
            let mut x = ML;
            for ((col, w), (badge, lines)) in t.cols.iter().zip(&widths).zip(cells) {
                let mut base = self.y - pad - size * 0.95;
                if let Some(s) = badge {
                    self.badge(x + pad, base, s);
                }
                for (i, line) in lines.iter().enumerate() {
                    let lw = line.last().map_or(0.0, |r| r.x + width(r.bold, &r.text, size));
                    let lx = if col.numeric { x + w - pad - lw } else { x + pad };
                    let _ = i;
                    self.draw_runs(lx, base, size, line);
                    base -= lh;
                }
                x += w;
            }
            self.y -= h;
            self.hline(ML, self.y, CW, LINE, 0.5);
        }
        self.y -= 8.0;
    }

    fn bars(&mut self, bars: &[(String, f64)], unit: &str) {
        if bars.is_empty() {
            return;
        }
        let label_w = 170.0;
        let max = bars.iter().map(|b| b.1).fold(0.0f64, f64::max).max(1e-9);
        let bar_max = CW - label_w - 52.0;
        let row = 15.0;
        for (label, v) in bars {
            self.need(row);
            let base = self.y - 10.5;
            let short = fit(false, label, 7.8, label_w - 10.0);
            let lw = width(false, &short, 7.8);
            self.text(ML + label_w - 8.0 - lw, base, 7.8, false, MUTED, &short);
            let bw = (bar_max * (*v / max) as f32).max(0.5);
            self.fill_rect(ML + label_w, self.y - row + 3.0, bw, row - 5.0, rgb(0xc98a6c));
            self.text(ML + label_w + bw + 5.0, base, 7.8, false, FG, &format!("{v:.1}{unit}"));
            self.y -= row;
        }
        self.y -= 8.0;
    }

    fn line_chart(&mut self, points: &[(String, f64)], unit: &str) {
        if points.len() < 2 {
            self.para(ML, CW, SMALL, &[Span::muted("The trend chart appears after two or more ingests.")], MUTED);
            return;
        }
        let h = 120.0;
        self.need(h + 10.0);
        let top = self.y;
        let (x0, x1) = (ML + 30.0, ML + CW - 40.0);
        let (y0, y1) = (top - h + 18.0, top - 10.0);
        let max = points.iter().map(|p| p.1).fold(0.0f64, f64::max).max(1e-9) * 1.1;
        let px = |i: usize| x0 + (x1 - x0) * i as f32 / (points.len() - 1) as f32;
        let py = |v: f64| y0 + (y1 - y0) * (v / max) as f32;
        self.hline(x0, y0, x1 - x0, LINE, 0.8);
        {
            let c = self.c();
            c.set_stroke_rgb(ACCENT.0, ACCENT.1, ACCENT.2);
            c.set_line_width(1.6);
            c.set_line_join(LineJoinStyle::RoundJoin);
            c.set_line_cap(LineCapStyle::RoundCap);
            for (i, p) in points.iter().enumerate() {
                if i == 0 {
                    c.move_to(px(i), py(p.1));
                } else {
                    c.line_to(px(i), py(p.1));
                }
            }
            c.stroke();
            c.set_fill_rgb(ACCENT.0, ACCENT.1, ACCENT.2);
            for (i, p) in points.iter().enumerate() {
                circle(c, px(i), py(p.1), 2.2);
            }
        }
        let first = &points[0];
        let last = points.last().expect("len >= 2");
        self.text(x0, y0 - 11.0, 7.5, false, MUTED, &first.0);
        let lw = width(false, &last.0, 7.5);
        self.text(x1 - lw, y0 - 11.0, 7.5, false, MUTED, &last.0);
        let v = format!("{:.1}{unit}", last.1);
        let vw = width(true, &v, 8.0);
        self.text((px(points.len() - 1) - vw / 2.0).min(ML + CW - vw), py(last.1) + 6.0, 8.0, true, FG, &v);
        self.y = top - h - 6.0;
    }

    fn steps(&mut self, steps: &[Vec<Span>]) {
        for (i, s) in steps.iter().enumerate() {
            let lh = BODY * 1.42;
            let lines = wrap(s, CW - 18.0, BODY, 0.0, FG);
            self.need(lh * lines.len().min(2) as f32);
            self.text(ML, self.y - BODY * 0.95, BODY, true, ACCENT, &format!("{}.", i + 1));
            for line in lines {
                self.need(lh);
                self.draw_runs(ML + 18.0, self.y - BODY * 0.95, BODY, &line);
                self.y -= lh;
            }
            self.y -= 3.0;
        }
        self.y -= 4.0;
    }

    fn finding(&mut self, severity: Severity, title: &str, paras: &[(Option<String>, String)], note: Option<&str>, items: &[String]) {
        self.need(60.0);
        self.y -= 6.0;
        let indent = width(true, &sev_str(severity).to_uppercase(), 6.5) + 14.0;
        let size = 10.5;
        let lines = wrap(&[Span::bold(title)], CW, size, indent, FG);
        let base = self.y - size * 0.95;
        self.badge(ML, base + 0.5, severity);
        for line in lines {
            self.need(size * 1.4);
            self.draw_runs(ML, self.y - size * 0.95, size, &line);
            self.y -= size * 1.4;
        }
        self.y -= 2.0;
        for (lead, text) in paras {
            let mut spans = Vec::new();
            if let Some(l) = lead {
                spans.push(Span::bold(format!("{l} ")));
            }
            spans.push(Span::plain(text.clone()));
            self.para(ML, CW, 9.0, &spans, FG);
            self.y -= 2.0;
        }
        if let Some(n) = note {
            self.para(ML, CW, SMALL, &[Span::muted(n)], MUTED);
        }
        if !items.is_empty() {
            let size = 7.6;
            let lh = size * 1.4;
            self.y -= 2.0;
            for item in items {
                for line in wrap(&[Span::plain(item.clone())], CW - 14.0, size, 0.0, FG) {
                    self.need(lh);
                    self.fill_rect(ML, self.y - lh, CW, lh, PANEL);
                    self.draw_runs(ML + 7.0, self.y - size * 1.0, size, &line);
                    self.y -= lh;
                }
            }
        }
        self.y -= 8.0;
        self.hline(ML, self.y, CW, LINE, 0.5);
        self.y -= 2.0;
    }

    fn run(&mut self) {
        let d = self.doc;
        for line in wrap(&[Span::bold(&d.title)], CW, 19.0, 0.0, FG) {
            self.draw_runs(ML, self.y - 18.0, 19.0, &line);
            self.y -= 19.0 * 1.3;
        }
        self.y -= 2.0;
        self.para(ML, CW, 8.5, &[Span::muted(&d.subtitle)], MUTED);
        self.y -= 4.0;
        for (i, b) in d.blocks.iter().enumerate() {
            let next = d.blocks.get(i + 1);
            match b {
                Block::Heading(t) => self.heading(t, next),
                Block::Subheading(t) => self.subheading(t, next),
                Block::Para(s) => {
                    self.para(ML, CW, BODY, s, FG);
                    self.y -= 4.0;
                }
                Block::Kpis(k) => self.kpis(k),
                Block::Table(t) => self.table(t),
                Block::Bars { bars, unit } => self.bars(bars, unit),
                Block::Line { points, unit } => self.line_chart(points, unit),
                Block::Steps(s) => self.steps(s),
                Block::Finding { severity, title, paras, note, items } => self.finding(*severity, title, paras, note.as_deref(), items),
            }
        }
        if let Some(f) = &d.footnote {
            // Kept on one page.
            let n = wrap(&[Span::muted(f)], CW, 7.5, 0.0, MUTED).len();
            self.need(6.0 + n as f32 * 7.5 * 1.42);
            self.y -= 6.0;
            self.para(ML, CW, 7.5, &[Span::muted(f)], MUTED);
        }
        // Footers, once the page count is known.
        let total = self.pages.len();
        let title = fit(false, &d.title, 7.5, CW - 90.0);
        for i in 0..total {
            let saved = self.pages.len();
            debug_assert_eq!(saved, total);
            // Draw on page i: temporarily move it to the end.
            let page = self.pages.remove(i);
            self.pages.push(page);
            self.hline(ML, 40.0, CW, LINE, 0.5);
            self.text(ML, 28.0, 7.5, false, MUTED, &title);
            let n = format!("Page {} of {total}", i + 1);
            let nw = width(false, &n, 7.5);
            self.text(ML + CW - nw, 28.0, 7.5, false, MUTED, &n);
            let page = self.pages.pop().expect("pushed");
            self.pages.insert(i, page);
        }
    }
}

/// Room the start of `b` needs, so a heading is never left alone at the
/// bottom of a page.
fn min_height(b: Option<&Block>) -> f32 {
    match b {
        None => 0.0,
        Some(Block::Heading(_)) | Some(Block::Subheading(_)) => 40.0,
        Some(Block::Para(_)) | Some(Block::Steps(_)) => 2.0 * BODY * 1.42,
        Some(Block::Kpis(_)) => 75.0,
        Some(Block::Table(_)) => 48.0,
        Some(Block::Bars { .. }) => 45.0,
        Some(Block::Line { points, .. }) => if points.len() < 2 { 14.0 } else { 130.0 },
        Some(Block::Finding { .. }) => 70.0,
    }
}

/// A filled circle (four Bézier arcs).
fn circle(c: &mut Content, cx: f32, cy: f32, r: f32) {
    let k = 0.552_284_8 * r;
    c.move_to(cx + r, cy);
    c.cubic_to(cx + r, cy + k, cx + k, cy + r, cx, cy + r);
    c.cubic_to(cx - k, cy + r, cx - r, cy + k, cx - r, cy);
    c.cubic_to(cx - r, cy - k, cx - k, cy - r, cx, cy - r);
    c.cubic_to(cx + k, cy - r, cx + r, cy - k, cx + r, cy);
    c.fill_nonzero();
}

/// `text` shortened with "…" to fit `max` points.
fn fit(bold: bool, text: &str, size: f32, max: f32) -> String {
    if width(bold, text, size) <= max {
        return text.to_string();
    }
    let mut s: String = text.to_string();
    while !s.is_empty() && width(bold, &format!("{s}…"), size) > max {
        s.pop();
    }
    format!("{}…", s.trim_end())
}

/// One word (or part of a word) with its style; `None` in a piece list is a
/// hard line break.
struct Piece {
    text: String,
    bold: bool,
    color: Rgb,
    /// A space follows (in the source text).
    space: bool,
}

/// Wrap styled text into lines at most `w` points wide; the first line starts
/// `indent` points in. Words longer than a line are broken between characters.
/// Wrapped text: lines of runs.
type Lines = Vec<Vec<Run>>;

fn wrap(spans: &[Span], w: f32, size: f32, indent: f32, color: Rgb) -> Vec<Vec<Run>> {
    let mut pieces: Vec<Option<Piece>> = Vec::new();
    for s in spans {
        let c = if s.muted { MUTED } else { color };
        let mut cur = String::new();
        for ch in s.text.chars() {
            if ch == ' ' || ch == '\n' || ch == '\t' {
                if !cur.is_empty() {
                    pieces.push(Some(Piece { text: std::mem::take(&mut cur), bold: s.bold, color: c, space: true }));
                } else if let Some(Some(p)) = pieces.last_mut() {
                    p.space = true;
                }
                if ch == '\n' {
                    pieces.push(None);
                }
            } else {
                cur.push(ch);
            }
        }
        if !cur.is_empty() {
            pieces.push(Some(Piece { text: cur, bold: s.bold, color: c, space: false }));
        }
    }
    let mut lines: Vec<Vec<Run>> = Vec::new();
    let mut line: Vec<Run> = Vec::new();
    let mut x = indent;
    let mut gap = 0.0f32;
    for p in pieces {
        let Some(p) = p else {
            lines.push(std::mem::take(&mut line));
            x = 0.0;
            gap = 0.0;
            continue;
        };
        let pw = width(p.bold, &p.text, size);
        let sw = width(p.bold, " ", size);
        if !line.is_empty() && x + gap + pw > w {
            lines.push(std::mem::take(&mut line));
            x = 0.0;
            gap = 0.0;
        }
        if pw > w - x {
            // Break a long word between characters.
            let mut part = String::new();
            for ch in p.text.chars() {
                let cand = format!("{part}{ch}");
                if !part.is_empty() && x + gap + width(p.bold, &cand, size) > w {
                    line.push(Run { x: x + gap, text: std::mem::take(&mut part), bold: p.bold, color: p.color });
                    lines.push(std::mem::take(&mut line));
                    x = 0.0;
                    gap = 0.0;
                }
                part.push(ch);
            }
            let partw = width(p.bold, &part, size);
            line.push(Run { x: x + gap, text: part, bold: p.bold, color: p.color });
            x += gap + partw;
        } else {
            // Same style as the previous run: extend it (real spaces, so the
            // text copies and searches as written).
            match line.last_mut() {
                Some(last) if last.bold == p.bold && last.color == p.color && (gap == 0.0 || gap == sw) => {
                    if gap > 0.0 {
                        last.text.push(' ');
                    }
                    last.text.push_str(&p.text);
                }
                _ => line.push(Run { x: x + gap, text: p.text, bold: p.bold, color: p.color }),
            }
            x += gap + pw;
        }
        gap = if p.space { sw } else { 0.0 };
    }
    if !line.is_empty() || lines.is_empty() {
        lines.push(line);
    }
    lines
}

/// Column widths filling the content width: numeric columns at their natural
/// width, text columns sharing the rest by their natural widths.
fn col_widths(t: &Table, size: f32, hsize: f32, pad: f32) -> Vec<f32> {
    let n = t.cols.len();
    let mut natural = vec![0.0f32; n];
    for (i, c) in t.cols.iter().enumerate() {
        natural[i] = width(true, &c.title.to_uppercase(), hsize);
    }
    for r in &t.rows {
        for (i, c) in r.iter().enumerate().take(n) {
            natural[i] = natural[i].max(cell_width(c, size));
        }
    }
    let natural: Vec<f32> = natural.iter().map(|w| w + 2.0 * pad + 1.0).collect();
    let total: f32 = natural.iter().sum();
    if total <= CW {
        // Spread the slack over the text columns.
        let text_total: f32 = t.cols.iter().zip(&natural).filter(|(c, _)| !c.numeric).map(|(_, w)| w).sum();
        let slack = CW - total;
        return t
            .cols
            .iter()
            .zip(&natural)
            .map(|(c, w)| if c.numeric || text_total == 0.0 { *w + if text_total == 0.0 { slack / n as f32 } else { 0.0 } } else { w + slack * w / text_total })
            .collect();
    }
    let fixed: f32 = t.cols.iter().zip(&natural).filter(|(c, _)| c.numeric).map(|(_, w)| w.min(CW / 4.0)).sum();
    let avail = (CW - fixed).max(60.0 * n as f32);
    // Text columns: proportional to the square root of their natural width,
    // so one long column does not squeeze the others to nothing.
    let weights: Vec<f32> = t.cols.iter().zip(&natural).map(|(c, w)| if c.numeric { 0.0 } else { w.sqrt() }).collect();
    let wsum: f32 = weights.iter().sum::<f32>().max(1e-6);
    let mut out: Vec<f32> = t.cols.iter().zip(&natural).zip(&weights).map(|((c, w), k)| if c.numeric { w.min(CW / 4.0) } else { (avail * k / wsum).min(*w) }).collect();
    // Give space freed by narrow text columns to the wider ones.
    let used: f32 = out.iter().sum();
    let left = CW - used;
    if left > 0.5 {
        let grow: Vec<usize> = (0..n).filter(|&i| !t.cols[i].numeric && out[i] < natural[i]).collect();
        let gsum: f32 = grow.iter().map(|&i| natural[i] - out[i]).sum::<f32>().max(1e-6);
        for &i in &grow {
            out[i] += left * (natural[i] - out[i]) / gsum;
        }
    }
    out
}

fn cell_width(c: &Cell, size: f32) -> f32 {
    let badge = c.badge.map_or(0.0, |s| width(true, &sev_str(s).to_uppercase(), 6.5) + 12.0);
    // The longest line (cells may hold several).
    let (mut cur, mut max) = (badge, 0.0f32);
    for s in &c.spans {
        let mut parts = s.text.split('\n');
        if let Some(first) = parts.next() {
            cur += width(s.bold, first, size);
        }
        for part in parts {
            max = max.max(cur);
            cur = width(s.bold, part, size);
        }
    }
    max.max(cur)
}

fn deflate(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    e.write_all(data).expect("in-memory write");
    e.finish().expect("in-memory write")
}

/// PDF date from an RFC 3339 UTC timestamp (`2026-12-03T10:00:00Z`).
fn pdf_date(s: &str) -> Option<Date> {
    let n = |r: std::ops::Range<usize>| s.get(r).and_then(|x| x.parse::<u16>().ok());
    Some(
        Date::new(n(0..4)?)
            .month(n(5..7)? as u8)
            .day(n(8..10)? as u8)
            .hour(n(11..13)? as u8)
            .minute(n(14..16)? as u8)
            .second(n(17..19)? as u8)
            .utc_offset_hour(0),
    )
}

/// Six-letter subset tag derived from the glyph set (stable for equal input).
fn subset_tag(glyphs: &BTreeMap<u16, (char, f32)>, salt: u8) -> String {
    let mut h: u32 = 2_166_136_261 ^ salt as u32;
    for (g, (c, _)) in glyphs {
        for b in g.to_be_bytes().into_iter().chain((*c as u32).to_be_bytes()) {
            h = (h ^ b as u32).wrapping_mul(16_777_619);
        }
    }
    (0..6).map(|i| (b'A' + ((h >> (i * 5)) % 26) as u8) as char).collect()
}

/// Render `doc` as PDF. `created` is an RFC 3339 UTC timestamp.
pub fn render(doc: &Doc, created: &str) -> Vec<u8> {
    let mut l = Layout::new(doc);
    l.run();
    let Layout { pages, used, marks, .. } = l;

    let mut pdf = Pdf::new();
    let mut next = 1;
    let mut alloc = || {
        let r = Ref::new(next);
        next += 1;
        r
    };
    let catalog = alloc();
    let tree = alloc();
    let info = alloc();
    let outline = alloc();
    let page_ids: Vec<Ref> = pages.iter().map(|_| alloc()).collect();
    let content_ids: Vec<Ref> = pages.iter().map(|_| alloc()).collect();
    // Per font: type0, cid font, descriptor, font file, ToUnicode.
    let font_ids: Vec<[Ref; 5]> = (0..2).map(|_| [alloc(), alloc(), alloc(), alloc(), alloc()]).collect();
    let mark_ids: Vec<Ref> = marks.iter().map(|_| alloc()).collect();

    {
        let mut c = pdf.catalog(catalog);
        c.pages(tree);
        if !marks.is_empty() {
            c.outlines(outline);
            c.page_mode(pdf_writer::types::PageMode::UseOutlines);
        }
    }
    pdf.pages(tree).kids(page_ids.iter().copied()).count(page_ids.len() as i32);
    {
        let mut i = pdf.document_info(info);
        i.title(TextStr(&doc.title));
        i.producer(TextStr("CopperHound"));
        i.creator(TextStr("CopperHound"));
        if let Some(d) = pdf_date(created) {
            i.creation_date(d);
        }
    }
    for (i, content) in pages.into_iter().enumerate() {
        let mut p = pdf.page(page_ids[i]);
        p.media_box(Rect::new(0.0, 0.0, PAGE_W, PAGE_H));
        p.parent(tree);
        p.contents(content_ids[i]);
        {
            let mut r = p.resources();
            let mut f = r.fonts();
            f.pair(Name(b"F1"), font_ids[0][0]);
            f.pair(Name(b"F2"), font_ids[1][0]);
        }
        p.finish();
        let data = deflate(&content.finish().into_vec());
        pdf.stream(content_ids[i], &data).filter(Filter::FlateDecode);
    }

    let info_sys = SystemInfo { registry: Str(b"Adobe"), ordering: Str(b"Identity"), supplement: 0 };
    for (k, (u, ids)) in used.iter().zip(&font_ids).enumerate() {
        let f = &faces()[k];
        let [type0, cid, desc, file, cmap] = *ids;
        let tag = subset_tag(&u.glyphs, k as u8);
        let base = format!("{tag}+{}", f.ps_name);
        pdf.type0_font(type0)
            .base_font(Name(base.as_bytes()))
            .encoding_predefined(Name(b"Identity-H"))
            .descendant_font(cid)
            .to_unicode(cmap);
        {
            let mut c = pdf.cid_font(cid);
            c.subtype(CidFontType::Type2);
            c.base_font(Name(base.as_bytes()));
            c.system_info(info_sys);
            c.font_descriptor(desc);
            c.default_width(0.0);
            c.cid_to_gid_map_predefined(Name(b"Identity"));
            let mut w = c.widths();
            // Glyph 0 (.notdef) is always in the subset.
            let notdef = f.advance(0) * 1000.0;
            w.consecutive(0, [notdef]);
            for (gid, (_, adv)) in &u.glyphs {
                if *gid != 0 {
                    w.consecutive(*gid, [*adv]);
                }
            }
        }
        let s = 1000.0 / f.upem;
        let bb = f.bbox.map(|v| f32::from(v) * s);
        {
            let mut d = pdf.font_descriptor(desc);
            d.name(Name(base.as_bytes()));
            d.flags(FontFlags::NON_SYMBOLIC);
            d.bbox(Rect::new(bb[0], bb[1], bb[2], bb[3]));
            d.italic_angle(0.0);
            d.ascent(f32::from(f.ascender) * s);
            d.descent(f32::from(f.descender) * s);
            d.cap_height(f32::from(f.cap_height) * s);
            d.stem_v(if k == 1 { 120.0 } else { 80.0 });
            d.font_file2(file);
        }
        let subset = subsetter::subset(f.data, 0, &u.remap).expect("bundled font subsets");
        let packed = deflate(&subset);
        pdf.stream(file, &packed).filter(Filter::FlateDecode);
        let mut map = UnicodeCmap::new(Name(b"Custom"), info_sys);
        for (gid, (ch, _)) in &u.glyphs {
            map.pair(*gid, *ch);
        }
        let cmap_data = deflate(&map.finish().into_vec());
        pdf.cmap(cmap, &cmap_data).filter(Filter::FlateDecode);
    }

    if !marks.is_empty() {
        let mut o = pdf.outline(outline);
        o.first(mark_ids[0]);
        o.last(*mark_ids.last().expect("non-empty"));
        o.count(mark_ids.len() as i32);
        o.finish();
        for (i, (title, page, y)) in marks.iter().enumerate() {
            let mut it = pdf.outline_item(mark_ids[i]);
            it.title(TextStr(title));
            it.parent(outline);
            if i > 0 {
                it.prev(mark_ids[i - 1]);
            }
            if i + 1 < mark_ids.len() {
                it.next(mark_ids[i + 1]);
            }
            it.dest().page(page_ids[*page]).xyz(ML, *y + 10.0, None);
        }
    }
    pdf.finish()
}

/// The text of each page of a PDF written by [`render`], in drawing order
/// (one line per text run). A minimal reader for tests and checks: it
/// understands only this module's output.
#[doc(hidden)]
pub fn extract_text(pdf: &[u8]) -> Vec<String> {
    reader::page_texts(pdf)
}

mod reader {
    use super::*;
    use std::io::Read as _;

    pub(crate) fn streams(pdf: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut i = 0;
        while let Some(p) = find(&pdf[i..], b"stream\n") {
            let start = i + p + 7;
            let Some(e) = find(&pdf[start..], b"\nendstream") else { break };
            let raw = &pdf[start..start + e];
            let mut d = flate2::read::ZlibDecoder::new(raw);
            let mut v = Vec::new();
            if d.read_to_end(&mut v).is_ok() {
                out.push(v);
            } else {
                out.push(raw.to_vec());
            }
            i = start + e + 10;
        }
        out
    }

    fn find(h: &[u8], n: &[u8]) -> Option<usize> {
        h.windows(n.len()).position(|w| w == n)
    }

    /// Text of each page (lines in drawing order), using the ToUnicode maps.
    pub(crate) fn page_texts(pdf: &[u8]) -> Vec<String> {
        let ss = streams(pdf);
        // ToUnicode maps: font index by order of appearance (F1 then F2).
        let maps: Vec<BTreeMap<u16, char>> = ss
            .iter()
            .filter(|s| s.windows(11).any(|w| w == b"beginbfchar"))
            .map(|s| {
                let t = String::from_utf8_lossy(s);
                let mut m = BTreeMap::new();
                for line in t.lines() {
                    let parts: Vec<&str> = line.split(['<', '>']).filter(|p| !p.trim().is_empty()).collect();
                    if parts.len() == 2 && parts[0].len() == 4 {
                        if let (Ok(g), Ok(u)) = (u16::from_str_radix(parts[0], 16), u32::from_str_radix(parts[1], 16)) {
                            if let Some(c) = char::from_u32(u) {
                                m.insert(g, c);
                            }
                        }
                    }
                }
                m
            })
            .collect();
        let mut pages = Vec::new();
        for s in ss.iter().filter(|s| s.windows(2).any(|w| w == b"BT")) {
            let mut text = String::new();
            let mut font = 0usize;
            let mut i = 0;
            while i < s.len() {
                if s[i..].starts_with(b"/F1 ") {
                    font = 0;
                } else if s[i..].starts_with(b"/F2 ") {
                    font = 1;
                } else if s[i] == b'(' {
                    // Literal string with escapes.
                    let mut bytes = Vec::new();
                    i += 1;
                    let mut depth = 0;
                    while i < s.len() {
                        match s[i] {
                            b'\\' => {
                                i += 1;
                                match s[i] {
                                    b'n' => bytes.push(b'\n'),
                                    b'r' => bytes.push(b'\r'),
                                    b't' => bytes.push(b'\t'),
                                    b'b' => bytes.push(8),
                                    b'f' => bytes.push(12),
                                    b'0'..=b'7' => {
                                        let mut v = 0u32;
                                        let mut k = 0;
                                        while k < 3 && i < s.len() && (b'0'..=b'7').contains(&s[i]) {
                                            v = v * 8 + (s[i] - b'0') as u32;
                                            i += 1;
                                            k += 1;
                                        }
                                        i -= 1;
                                        bytes.push(v as u8);
                                    }
                                    c => bytes.push(c),
                                }
                            }
                            b'(' => {
                                depth += 1;
                                bytes.push(b'(');
                            }
                            b')' if depth > 0 => {
                                depth -= 1;
                                bytes.push(b')');
                            }
                            b')' => break,
                            c => bytes.push(c),
                        }
                        i += 1;
                    }
                    for pair in bytes.chunks(2) {
                        if pair.len() == 2 {
                            let g = u16::from_be_bytes([pair[0], pair[1]]);
                            text.push(maps.get(font).and_then(|m| m.get(&g)).copied().unwrap_or('\u{fffd}'));
                        }
                    }
                    text.push('\n');
                } else if s[i] == b'<' && s.get(i + 1) != Some(&b'<') {
                    // Hex string.
                    let end = s[i..].iter().position(|&c| c == b'>').map_or(s.len(), |p| i + p);
                    let hex: String = String::from_utf8_lossy(&s[i + 1..end]).chars().filter(|c| c.is_ascii_hexdigit()).collect();
                    for k in (0..hex.len() / 4 * 4).step_by(4) {
                        if let Ok(g) = u16::from_str_radix(&hex[k..k + 4], 16) {
                            text.push(maps.get(font).and_then(|m| m.get(&g)).copied().unwrap_or('\u{fffd}'));
                        }
                    }
                    text.push('\n');
                    i = end;
                }
                i += 1;
            }
            pages.push(text);
        }
        pages
    }
}

#[cfg(test)]
mod tests {
    use super::reader::page_texts;
    use super::*;
    use crate::doc::Col;

    fn sample() -> Doc {
        Doc {
            title: "Assessment — ÉXAMPLE Ωmega Пример".into(),
            subtitle: "Generated 2026-12-03".into(),
            blocks: vec![
                Block::Heading("1. Findings".into()),
                Block::Para(vec![Span::plain("Plain "), Span::bold("bold"), Span::muted(" muted (with parens) \\ backslash")]),
                Block::Kpis(vec![Kpi { value: "D".into(), label: "Posture grade".into(), tone: Tone::Sev(Severity::High), delta: Some(("▼ 2 since".into(), Tone::Good)) }]),
                Block::Table(Table {
                    cols: vec![Col::text("Severity"), Col::text("Finding"), Col::num("Items")],
                    rows: (0..120).map(|i| vec![Cell::sev(Severity::Critical), Cell::text(format!("Row {i} finding title")), Cell::text(i.to_string())]).collect(),
                }),
                Block::Heading("2. Details".into()),
                Block::Finding {
                    severity: Severity::High,
                    title: "A finding".into(),
                    paras: vec![(Some("Impact.".into()), "Something.".into())],
                    note: None,
                    items: vec!["WS01.EXAMPLE.TEST -[AdminTo]-> SRV01".into(), "x".repeat(400)],
                },
            ],
            footnote: Some("Small print.".into()),
        }
    }

    #[test]
    fn text_round_trips_and_pages_break() {
        let pdf = render(&sample(), "2026-12-03T10:00:00Z");
        assert!(pdf.starts_with(b"%PDF-"), "header");
        assert!(pdf.ends_with(b"%%EOF") || pdf.ends_with(b"%%EOF\n"), "trailer");
        let pages = page_texts(&pdf);
        assert!(pages.len() >= 3, "120 rows need several pages: {}", pages.len());
        let all = pages.join("\n");
        assert!(all.contains("Assessment — ÉXAMPLE Ωmega Пример"), "non-Latin text survives");
        assert!(all.contains("muted (with parens) \\ backslash"));
        for i in [0, 59, 119] {
            assert!(all.contains(&format!("Row {i} finding title")), "row {i}");
        }
        // The header repeats on each page the table continues on.
        assert!(pages.iter().filter(|p| p.contains("FINDING\n")).count() >= 2);
        let n = pages.len();
        assert!(pages[n - 1].contains(&format!("Page {n} of {n}")));
        assert!(pages[0].contains(&format!("Page 1 of {n}")));
        assert!(!all.contains('\u{fffd}'), "every glyph maps back");
        // The 400-character word is broken across lines, never past the margin.
        assert_eq!(all.matches('x').count(), 400, "no character lost or duplicated");
        // Bookmarks for both headings.
        let s = String::from_utf8_lossy(&pdf);
        assert!(s.contains("/Outlines") && s.contains("/Count 2"));
    }

    #[test]
    fn wrap_respects_width() {
        let spans = [Span::plain("the quick brown fox jumps over the lazy dog ".repeat(20))];
        for w in [80.0, 200.0, 495.0] {
            let lines = wrap(&spans, w, 9.0, 12.0, FG);
            assert!(lines.len() > 1);
            for (i, l) in lines.iter().enumerate() {
                let last = l.last().unwrap();
                let end = last.x + width(last.bold, &last.text, 9.0);
                assert!(end <= w + 0.01, "line {i} ends at {end} > {w}");
                if i == 0 {
                    assert!(l[0].x >= 12.0, "indent");
                }
            }
        }
        // No text is lost.
        let lines = wrap(&spans, 120.0, 9.0, 0.0, FG);
        let words: usize = lines.iter().flatten().map(|r| r.text.split(' ').count()).sum();
        assert_eq!(words, 9 * 20);
        // One run per line when the style does not change.
        assert!(lines.iter().all(|l| l.len() == 1));
        // A newline starts a new line even when the text fits.
        let lines = wrap(&[Span::plain("a -> b\nc -> d")], 495.0, 9.0, 0.0, FG);
        let text: Vec<String> = lines.iter().map(|l| l.iter().map(|r| r.text.as_str()).collect()).collect();
        assert_eq!(text, ["a -> b", "c -> d"]);
    }

    #[test]
    fn same_input_same_bytes() {
        let a = render(&sample(), "2026-12-03T10:00:00Z");
        let b = render(&sample(), "2026-12-03T10:00:00Z");
        assert_eq!(a, b);
        // Small: fonts are subsets, streams compressed.
        assert!(a.len() < 120_000, "{} bytes", a.len());
    }
}
