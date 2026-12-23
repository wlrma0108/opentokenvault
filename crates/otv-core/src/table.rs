//! Tables inside text: rows pasted from a spreadsheet, CSV, Markdown.
//!
//! `계좌번호` at the top of a column says what the bare digits below it are,
//! but a detector that reads line by line never sees the two together.

use std::ops::Range;

/// Header cells are short; a longer one means a sentence with commas in it.
const MAX_HEADER_CHARS: usize = 20;

pub(crate) struct Table {
    /// Byte range of the header row.
    pub header: Range<usize>,
    /// Cells below a header with a label: the label and the cell's byte range.
    pub cells: Vec<(String, Range<usize>)>,
}

/// Find tables in `text`. `label` tells whether a header cell names something
/// worth looking for, and in which words.
pub(crate) fn tables(text: &str, label: impl Fn(&str) -> Option<String>) -> Vec<Table> {
    let mut out = Vec::new();
    let mut lines = lines(text).peekable();
    while let Some(header) = lines.next() {
        let Some(first_row) = lines.peek() else {
            break;
        };
        let Some((sep, columns)) = ['\t', '|', ','].into_iter().find_map(|sep| {
            let head = &text[header.clone()];
            if !head.contains(sep) || !text[first_row.clone()].contains(sep) {
                return None;
            }
            let cells = split(text, &header, sep);
            let ok = cells.len() == split(text, first_row, sep).len()
                && cells.iter().all(|c| is_header(&text[c.clone()]));
            ok.then(|| {
                let labels = cells.iter().map(|c| label(&text[c.clone()]));
                (sep, labels.collect::<Vec<_>>())
            })
        }) else {
            continue;
        };
        if columns.iter().all(Option::is_none) {
            continue;
        }
        let mut cells = Vec::new();
        while let Some(row) = lines.peek().map(|r| split(text, r, sep)) {
            if row.len() != columns.len() {
                break;
            }
            lines.next();
            for (label, cell) in columns.iter().zip(row) {
                if let (Some(label), false) = (label, cell.is_empty()) {
                    cells.push((label.clone(), cell));
                }
            }
        }
        out.push(Table { header, cells });
    }
    out
}

fn is_header(cell: &str) -> bool {
    cell.chars().count() <= MAX_HEADER_CHARS && !cell.contains(|c: char| c.is_ascii_digit())
}

fn lines(text: &str) -> impl Iterator<Item = Range<usize>> + '_ {
    let mut at = 0;
    text.split_inclusive('\n').map(move |l| {
        let start = at;
        at += l.len();
        start..start + l.trim_end_matches(['\n', '\r']).len()
    })
}

/// Byte ranges of the cells of one line, without blanks and quotes around
/// them. A separator inside double quotes does not count.
fn split(text: &str, line: &Range<usize>, sep: char) -> Vec<Range<usize>> {
    let mut cells = Vec::new();
    let mut from = line.start;
    let mut quoted = false;
    for (i, c) in text[line.clone()].char_indices() {
        if c == '"' {
            quoted = !quoted;
        } else if c == sep && !quoted {
            cells.push(trim(text, from..line.start + i));
            from = line.start + i + c.len_utf8();
        }
    }
    cells.push(trim(text, from..line.end));
    cells
}

fn trim(text: &str, cell: Range<usize>) -> Range<usize> {
    let blank = |c: char| c.is_whitespace() || c == '"';
    let s = &text[cell.clone()];
    let start = cell.start + (s.len() - s.trim_start_matches(blank).len());
    start..start.max(cell.start + s.trim_end_matches(blank).len())
}
