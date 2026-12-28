//! Text of PDF attachments.
//!
//! A masked PDF cannot be written back reliably: text sits in fonts, pictures,
//! annotations and old revisions. So the proxy reads the text, masks it, and
//! sends only that. Whatever the reader misses is lost to the model, never
//! leaked.
//!
//! PDF parsers are large and get hostile input. Reading happens in a child
//! process ([`read_stdin`], the hidden `read-pdf` command) with an empty
//! environment and hard limits on memory and CPU time. On Linux it also gives
//! up, before it sees the first byte, every system call but the few needed to
//! compute: a parser taken over by a crafted file can open no file or socket,
//! start no process and signal none. If it crashes or runs over, the
//! attachment is refused.
//!
//! The parser gives characters and positions; `layout` turns them into lines.
//! That step matters for masking: a table row whose cells run together
//! (`900101-1234567110-234-…`) hides the identifiers from any detector.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use otv_core::PdfReader;
use pdf_oxide::extractors::forms::{FieldValue, FormExtractor};
use pdf_oxide::extractors::SpanMergingConfig;
use pdf_oxide::PdfDocument;

/// Address space of the child.
const MAX_MEMORY: u64 = 512 * 1024 * 1024;
/// CPU seconds of the child.
const MAX_CPU: u64 = 10;
/// Longer documents are refused.
const MAX_PAGES: usize = 500;
/// Text longer than this is refused.
const MAX_TEXT: usize = 8 * 1024 * 1024;

/// A reader that runs `exe read-pdf` for every PDF.
pub fn reader(exe: PathBuf) -> PdfReader {
    PdfReader::new(move |pdf| match run(&exe, pdf) {
        Ok(text) => Some(text),
        Err(e) => {
            tracing::warn!(error = %e, "PDF attachment not readable");
            None
        }
    })
}

fn run(exe: &Path, pdf: &[u8]) -> Result<String, String> {
    let mut child = Command::new(exe)
        .arg("read-pdf")
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    let mut stdin = child.stdin.take().expect("piped");
    let stdout = child.stdout.take().expect("piped");
    let mut out = Vec::new();
    // The child reads all input before it writes, so this cannot deadlock.
    // A child that died early is reported by its exit status below.
    let _ = stdin.write_all(pdf);
    drop(stdin);
    let read = stdout.take(MAX_TEXT as u64 + 1).read_to_end(&mut out);
    if out.len() > MAX_TEXT {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|e| e.to_string())?;
    read.map_err(|e| e.to_string())?;
    if !status.success() {
        return Err(format!("reader ended with {status}"));
    }
    String::from_utf8(out).map_err(|e| e.to_string())
}

/// The child's side: PDF on stdin, text on stdout.
pub fn read_stdin() -> Result<(), String> {
    limit_resources()?;
    give_up_system_calls()?;
    let mut pdf = Vec::new();
    std::io::stdin()
        .read_to_end(&mut pdf)
        .map_err(|e| e.to_string())?;
    let text = text(pdf)?;
    std::io::stdout()
        .write_all(text.as_bytes())
        .map_err(|e| e.to_string())
}

#[cfg(unix)]
fn limit_resources() -> Result<(), String> {
    use rustix::process::{setrlimit, Resource, Rlimit};
    for (what, max) in [
        (Resource::As, MAX_MEMORY),
        (Resource::Cpu, MAX_CPU),
        // no core dump with customer data in it
        (Resource::Core, 0),
        (Resource::Fsize, 0),
    ] {
        let limit = Rlimit {
            current: Some(max),
            maximum: Some(max),
        };
        setrlimit(what, limit).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn limit_resources() -> Result<(), String> {
    Err("PDF attachments are read on Unix only".into())
}

/// Only memory, the open descriptors and the clock from here on. Anything else
/// fails with `EPERM`.
#[cfg(target_os = "linux")]
#[doc(hidden)] // for tests/sandbox.rs, which needs a process of its own
pub fn give_up_system_calls() -> Result<(), String> {
    use seccompiler::{BpfProgram, SeccompAction, SeccompFilter};
    let allowed = [
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_close,
        libc::SYS_brk,
        libc::SYS_mmap,
        libc::SYS_mremap,
        libc::SYS_munmap,
        libc::SYS_mprotect,
        libc::SYS_madvise,
        libc::SYS_futex,
        libc::SYS_getrandom,
        libc::SYS_clock_gettime,
        libc::SYS_sched_yield,
        libc::SYS_sigaltstack,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_exit,
        libc::SYS_exit_group,
    ];
    let arch = std::env::consts::ARCH
        .try_into()
        .map_err(|_| "no system call filter for this processor")?;
    let filter: BpfProgram = SeccompFilter::new(
        allowed.into_iter().map(|call| (call, vec![])).collect(),
        SeccompAction::Errno(libc::EPERM as u32),
        SeccompAction::Allow,
        arch,
    )
    .and_then(TryInto::try_into)
    .map_err(|e| e.to_string())?;
    seccompiler::apply_filter_all_threads(&filter).map_err(|e| e.to_string())
}

#[cfg(not(target_os = "linux"))]
fn give_up_system_calls() -> Result<(), String> {
    Ok(())
}

/// The text of `pdf`, page by page, then the values of its form fields.
fn text(pdf: Vec<u8>) -> Result<String, String> {
    let doc = PdfDocument::from_bytes(pdf).map_err(|e| e.to_string())?;
    if !doc.authenticate(b"").map_err(|e| e.to_string())? {
        return Err("password needed".into());
    }
    let pages = doc.page_count().map_err(|e| e.to_string())?;
    if pages > MAX_PAGES {
        return Err(format!("{pages} pages"));
    }
    let mut out = String::new();
    let (mut readable, mut unreadable) = (0usize, 0usize);
    for page in 0..pages {
        let (glyphs, starts) = glyphs(&doc, page)?;
        let page_text = layout(glyphs, &starts);
        for c in page_text.chars().filter(|c| !c.is_whitespace()) {
            // no mapping to Unicode, or a private one
            let bad = c == '\u{fffd}' || c.is_control() || ('\u{e000}'..='\u{f8ff}').contains(&c);
            *(if bad { &mut unreadable } else { &mut readable }) += 1;
        }
        out.push_str(&format!("[page {}]\n", page + 1));
        out.push_str(match page_text.is_empty() {
            true => "[no text on this page]\n",
            false => &page_text,
        });
    }
    let form = form_values(&doc);
    if readable + form.len() == 0 {
        return Err("no text, probably a scan".into());
    }
    if unreadable > readable {
        return Err("fonts without a Unicode mapping".into());
    }
    Ok(out + &form)
}

fn form_values(doc: &PdfDocument) -> String {
    let fields = FormExtractor::extract_fields(doc).unwrap_or_default();
    let mut out = String::new();
    for f in fields {
        let value = match f.value {
            FieldValue::Text(v) | FieldValue::Name(v) => v,
            FieldValue::Array(v) => v.join(", "),
            FieldValue::Boolean(v) => v.to_string(),
            FieldValue::None => continue,
        };
        let label = f.tooltip.filter(|t| !t.is_empty()).unwrap_or(f.full_name);
        out.push_str(&format!("{label}: {value}\n"));
    }
    if !out.is_empty() {
        out.insert_str(0, "[form fields]\n");
    }
    out
}

/// One character. `x` runs along the line and `y` grows upwards, also for
/// rotated text; `size` is the font size.
#[derive(Clone, Copy, Debug)]
struct Glyph {
    c: char,
    x: f32,
    y: f32,
    width: f32,
    size: f32,
    turn: i32,
}

/// Where a run of at least [`LONG_RUN`] characters drawn in one go begins.
type Start = (f32, f32);

const LONG_RUN: usize = 6;

fn glyphs(doc: &PdfDocument, page: usize) -> Result<(Vec<Glyph>, Vec<Start>), String> {
    let chars = doc.extract_chars(page).map_err(|e| e.to_string())?;
    let glyphs = chars
        .iter()
        .map(|c| {
            let turn = c.rotation_degrees.round() as i32;
            let (sin, cos) = (turn as f32).to_radians().sin_cos();
            Glyph {
                c: c.char,
                x: c.origin_x * cos + c.origin_y * sin,
                y: c.origin_y * cos - c.origin_x * sin,
                // the parser gives the advance along the page, not the line
                width: match cos.abs() {
                    ..0.1 => nominal_width(c.char) * c.font_size.abs(),
                    cos => c.advance_width / cos,
                },
                size: c.font_size.abs().max(1.0),
                turn,
            }
        })
        .filter(|g| g.x.is_finite() && g.y.is_finite() && g.width.is_finite())
        .collect();
    // The library's own spans merge neighbouring cells. Asked not to, they
    // still tell where each drawn string starts.
    let unmerged = SpanMergingConfig {
        severe_overlap_threshold_pt: f32::MAX,
        merge_tm_tj_runs: false,
        ..Default::default()
    };
    let starts = doc
        .extract_spans_with_config(page, unmerged)
        .unwrap_or_default()
        .iter()
        .filter(|s| s.text.chars().count() >= LONG_RUN)
        .map(|s| (s.bbox.x, s.bbox.y))
        .collect();
    Ok((glyphs, starts))
}

/// Rough width of a character in ems, where the parser gives none.
fn nominal_width(c: char) -> f32 {
    match c {
        ' ' | '-' | '.' | ',' | '\'' | '(' | ')' | 'i' | 'j' | 'l' | 't' | 'f' | 'r' | 'I' => 0.33,
        'm' | 'w' | 'M' | 'W' => 0.85,
        'A'..='Z' => 0.7,
        c if c.is_ascii() => 0.55,
        c if c < '\u{1100}' => 0.55,
        _ => 1.0,
    }
}

/// A stretch of a line without a wide gap.
#[derive(Debug)]
struct Cell {
    text: String,
    y: f32,
    left: f32,
    right: f32,
}

#[derive(Debug)]
struct Row {
    y: f32,
    size: f32,
    cells: Vec<Cell>,
}

/// Arrange characters as text: words by the gaps between them, table cells
/// separated by tabs, and columns of running text one after the other.
fn layout(mut glyphs: Vec<Glyph>, starts: &[Start]) -> String {
    glyphs.sort_by(|a, b| {
        a.turn
            .cmp(&b.turn)
            .then(b.y.total_cmp(&a.y))
            .then(a.x.total_cmp(&b.x))
    });
    let mut out = String::new();
    for same_turn in glyphs.chunk_by(|a, b| a.turn == b.turn) {
        let rows: Vec<Row> = same_turn
            .iter()
            .fold(Vec::<Vec<Glyph>>::new(), |mut lines, g| {
                match lines.last_mut() {
                    Some(l) if l[0].y - g.y < 0.3 * g.size.min(l[0].size) => l.push(*g),
                    _ => lines.push(vec![*g]),
                }
                lines
            })
            .iter()
            .map(|line| row(line, starts))
            .filter(|r| !r.cells.is_empty())
            .collect();
        for block in columns(rows) {
            write_block(&block, &mut out);
        }
    }
    out
}

fn row(line: &[Glyph], starts: &[Start]) -> Row {
    let mut line = line.to_vec();
    line.sort_by(|a, b| a.x.total_cmp(&b.x));
    let (y, size) = (line[0].y, line[0].size);
    let begins = |g: &Glyph| {
        starts
            .iter()
            .any(|(x, y)| (g.x - x).abs() < 0.1 * g.size && (g.y - y).abs() < 0.5 * g.size)
    };
    let mut cells: Vec<Cell> = Vec::new();
    for g in &line {
        // Strings printed over each other: every one goes on exactly where
        // its last character ended.
        let next = cells
            .iter()
            .rposition(|c| c.y == g.y && (g.x - c.right).abs() < 0.05 * g.size)
            .or(cells.len().checked_sub(1));
        let Some(cell) = next.map(|i| &mut cells[i]) else {
            if !g.c.is_whitespace() {
                cells.push(Cell::new(g));
            }
            continue;
        };
        let gap = g.x - cell.right;
        let last = cell.text.chars().next_back().unwrap_or(' ');
        if g.c.is_whitespace() {
            // counts as part of the gap
            if last != ' ' {
                cell.text.push(' ');
            }
            cell.right = cell.right.max(g.x + g.width);
            continue;
        }
        // Two long strings that meet digit to digit are two cells: widths of
        // fonts that are not embedded are estimates, and cells can touch.
        let abut = g.c.is_ascii_digit()
            && last.is_ascii_digit()
            && cell.text.chars().count() >= LONG_RUN
            && begins(g);
        if gap > 0.9 * g.size || gap < -0.4 * g.size || abut {
            cells.push(Cell::new(g));
            continue;
        }
        if gap > 0.2 * g.size && last != ' ' {
            cell.text.push(' ');
        }
        cell.text.push(g.c);
        cell.right = cell.right.max(g.x + g.width);
    }
    for cell in &mut cells {
        cell.text.truncate(cell.text.trim_end().len());
    }
    Row {
        y,
        size,
        cells: join_boxes(cells),
    }
}

impl Cell {
    fn new(g: &Glyph) -> Self {
        Self {
            text: g.c.into(),
            y: g.y,
            left: g.x,
            right: g.x + g.width,
        }
    }
}

/// Paper forms give every digit its own box: join a run of those.
fn join_boxes(cells: Vec<Cell>) -> Vec<Cell> {
    const MIN: usize = 6;
    let boxed = |c: &Cell| {
        let mut chars = c.text.chars().filter(|c| *c != ' ');
        chars.all(|ch| ch.is_ascii_digit() || ch == '-') && {
            // "9 0 0" when the boxes are narrow, "9" when they are wide
            c.text.split(' ').all(|w| w.len() == 1)
        }
    };
    let mut out: Vec<Cell> = Vec::new();
    for group in cells.chunk_by(|a, b| boxed(a) && boxed(b)) {
        let joined: String = group.iter().flat_map(|c| c.text.split(' ')).collect();
        if boxed(&group[0]) && joined.len() >= MIN {
            out.push(Cell {
                text: joined,
                y: group[0].y,
                left: group[0].left,
                right: group[group.len() - 1].right,
            });
        } else {
            out.extend(group.iter().map(|c| Cell {
                text: c.text.clone(),
                ..*c
            }));
        }
    }
    out
}

/// Split rows into blocks to be read one after the other. Side-by-side
/// columns of running text become separate blocks; tables stay whole.
fn columns(rows: Vec<Row>) -> Vec<Vec<Row>> {
    // Quadratic, so not for a page of thousands of lines.
    if rows.len() > 2000 {
        return vec![rows];
    }
    let mut blocks = Vec::new();
    let mut plain: Vec<Row> = Vec::new();
    let mut rest = rows;
    while !rest.is_empty() {
        let Some((len, at)) = side_by_side(&rest) else {
            plain.push(rest.remove(0));
            continue;
        };
        if !plain.is_empty() {
            blocks.push(std::mem::take(&mut plain));
        }
        let tail = rest.split_off(len);
        let (mut left, mut right) = (Vec::new(), Vec::new());
        for r in std::mem::replace(&mut rest, tail) {
            let (l, rr): (Vec<Cell>, Vec<Cell>) = r.cells.into_iter().partition(|c| c.left < at);
            for (side, cells) in [(&mut left, l), (&mut right, rr)] {
                if !cells.is_empty() {
                    side.push(Row { cells, ..r });
                }
            }
        }
        blocks.push(left);
        // a page can have more than two columns
        blocks.extend(columns(right));
    }
    if !plain.is_empty() {
        blocks.push(plain);
    }
    blocks
}

/// How many of the first rows are set in two columns, and where to cut them.
fn side_by_side(rows: &[Row]) -> Option<(usize, f32)> {
    let mut gutters: Vec<(f32, f32)> = vec![(f32::MIN, f32::MAX)];
    let mut len = 0;
    for r in rows {
        let next = narrow(&gutters, r);
        let had = gutters.iter().any(|g| inner(g, &rows[..len]));
        if had && !next.iter().any(|g| inner(g, &rows[..len])) {
            break; // this row spans what were two columns
        }
        gutters = next;
        len += 1;
    }
    let rows = &rows[..len];
    // Running text: several cells on each side, mostly long ones.
    let prose = |left: bool, at: f32| {
        let mut lengths: Vec<usize> = rows
            .iter()
            .flat_map(|r| &r.cells)
            .filter(|c| (c.left < at) == left)
            .map(|c| c.text.chars().count())
            .collect();
        lengths.sort_unstable();
        lengths.len() >= 4 && lengths[lengths.len() / 2] >= 15
    };
    gutters
        .iter()
        .filter(|g| inner(g, rows))
        .map(|(a, b)| (a + b) / 2.0)
        .find(|at| prose(true, *at) && prose(false, *at))
        .map(|at| (len, at))
}

/// What `r` leaves free of the vertical strips `gutters`.
fn narrow(gutters: &[(f32, f32)], r: &Row) -> Vec<(f32, f32)> {
    let mut free = gutters.to_vec();
    for c in &r.cells {
        free = free
            .into_iter()
            .flat_map(|(a, b)| [(a, b.min(c.left)), (a.max(c.right), b)])
            .filter(|(a, b)| b - a > 0.8 * r.size)
            .collect();
        free.dedup();
    }
    free
}

/// Does the strip have cells on both sides?
fn inner(&(a, b): &(f32, f32), rows: &[Row]) -> bool {
    let cells = || rows.iter().flat_map(|r| &r.cells);
    a > f32::MIN
        && b < f32::MAX
        && cells().any(|c| c.right <= a + 0.1)
        && cells().any(|c| c.left >= b - 0.1)
}

fn write_block(rows: &[Row], out: &mut String) {
    let mut above: Option<&Row> = None;
    for r in rows {
        let line = r
            .cells
            .iter()
            .map(|c| c.text.as_str())
            .collect::<Vec<_>>()
            .join("\t");
        // Vertical writing: single characters stacked on top of each other.
        let stacked = above.is_some_and(|a| {
            let (p, c) = (&a.cells[0], &r.cells[0]);
            let single = |r: &Row| r.cells.len() == 1 && r.cells[0].text.chars().count() == 1;
            single(a)
                && single(r)
                && (p.left - c.left).abs() < 0.5 * r.size
                && a.y - r.y < 2.0 * r.size
        });
        if !stacked && !(above.is_some() && continues_number(out, &line)) && !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&line);
        above = Some(r);
    }
    out.push('\n');
}

/// Was an identifier such as `900101-12` / `34567` broken over two lines?
fn continues_number(before: &str, line: &str) -> bool {
    let part = |c: &char| c.is_ascii_digit() || *c == '-';
    let (tail, head): (Vec<char>, Vec<char>) = (
        before.chars().rev().take_while(part).collect(),
        line.chars().take_while(part).collect(),
    );
    let all = || tail.iter().chain(&head);
    !tail.is_empty()
        && !head.is_empty()
        && all().any(|c| *c == '-')
        && (9..=19).contains(&all().filter(|c| c.is_ascii_digit()).count())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Text set at (x, y), 10 pt, 6 pt per character (10 for Hangul).
    fn put(x: f32, y: f32, s: &str) -> Vec<Glyph> {
        let mut x = x;
        s.chars()
            .map(|c| {
                let width = if c.is_ascii() { 6.0 } else { 10.0 };
                x += width;
                Glyph {
                    c,
                    x: x - width,
                    y,
                    width,
                    size: 10.0,
                    turn: 0,
                }
            })
            .collect()
    }

    fn lay(parts: &[(f32, f32, &str)]) -> String {
        layout(
            parts.iter().flat_map(|(x, y, s)| put(*x, *y, s)).collect(),
            &[],
        )
    }

    #[test]
    fn rows_become_lines_and_wide_gaps_tabs() {
        let page = lay(&[
            (150.0, 700.5, "계좌번호"),
            (50.0, 700.0, "고객명"),
            (50.0, 680.0, "김민수"),
            (150.0, 680.0, "110-234-567890"),
            (50.0, 660.0, "a"),
            (59.0, 660.0, "b"),
        ]);
        assert_eq!(page, "고객명\t계좌번호\n김민수\t110-234-567890\na b\n");
    }

    #[test]
    fn cells_that_touch_are_kept_apart() {
        let mut row = put(50.0, 700.0, "900101-1234567");
        row.extend(put(134.0, 700.0, "110-234-567890"));
        assert_eq!(
            layout(row.clone(), &[(50.0, 700.0), (134.0, 698.0)]),
            "900101-1234567\t110-234-567890\n"
        );
        assert_eq!(layout(row, &[]), "900101-1234567110-234-567890\n");
    }

    #[test]
    fn strings_printed_over_each_other_are_kept_apart() {
        let page = lay(&[
            (50.0, 700.0, "900101-1234567"),
            (81.0, 700.0, "010-1234-5678"),
        ]);
        assert_eq!(page, "900101-1234567\t010-1234-5678\n");
    }

    #[test]
    fn digits_in_boxes_are_joined() {
        for step in [12.0, 25.0] {
            let mut parts = vec![(20.0, 700.0, "번호")];
            let digits: Vec<String> = "9001011234567".chars().map(String::from).collect();
            for (i, d) in digits.iter().enumerate() {
                parts.push((100.0 + step * i as f32, 700.0, d));
            }
            assert_eq!(lay(&parts), "번호\t9001011234567\n", "{step}");
        }
        // a table of small numbers is not an identifier
        assert_eq!(
            lay(&[(0.0, 9.0, "1"), (50.0, 9.0, "2"), (99.0, 9.0, "3")]),
            "1\t2\t3\n"
        );
    }

    #[test]
    fn identifiers_broken_over_lines_are_joined() {
        assert_eq!(
            lay(&[(0.0, 50.0, "a 900101-12"), (0.0, 35.0, "34567 b")]),
            "a 900101-1234567 b\n"
        );
        assert_eq!(
            lay(&[(0.0, 50.0, "in 2024"), (0.0, 35.0, "100 people")]),
            "in 2024\n100 people\n"
        );
    }

    #[test]
    fn columns_of_text_are_read_one_after_the_other() {
        let mut parts = vec![(50.0, 720.0, "a headline that runs over both of the columns")];
        for i in 0..5 {
            let y = 700.0 - 12.0 * i as f32;
            parts.push((50.0, y, "left column of text"));
            parts.push((200.0, y - 4.0, "right column of text"));
        }
        let page = lay(&parts);
        let lines: Vec<&str> = page.lines().filter(|l| !l.is_empty()).collect();
        assert_eq!(lines.len(), 11);
        assert!(lines[1..6].iter().all(|l| l.starts_with("left")), "{page}");
        assert!(lines[6..].iter().all(|l| l.starts_with("right")), "{page}");
    }

    #[test]
    fn vertical_and_rotated_text_stays_together() {
        let digits: Vec<String> = "900101-1234567".chars().map(String::from).collect();
        let column: Vec<(f32, f32, &str)> = digits
            .iter()
            .enumerate()
            .map(|(i, d)| (300.0, 700.0 - 11.0 * i as f32, d.as_str()))
            .collect();
        assert_eq!(lay(&column), "900101-1234567\n");
        let pdf = include_bytes!("../tests/pdf/rotated.pdf").to_vec();
        let page = text(pdf).unwrap();
        assert!(
            page.contains("RRN 900101-1234567 phone 010-1234-5678"),
            "{page}"
        );
    }
}
