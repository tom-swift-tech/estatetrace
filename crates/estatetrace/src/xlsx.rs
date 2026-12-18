//! Minimal Office Open XML (.xlsx) writer on the `zip` crate the backup code already uses,
//! so the Excel export adds no dependency.
//!
//! Scope is deliberately small: string and number cells, a bold frozen header row with an
//! autofilter, and column widths. Every text value is written as an inline string (`t="inlineStr"`),
//! never as a formula, so a resource name or tag value that starts with `=`, `+`, `-` or `@`
//! cannot run as a formula when the workbook is opened.

use anyhow::Result;
use std::io::{Cursor, Write};
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

/// Excel's per-cell text limit.
const MAX_CELL_CHARS: usize = 32_767;

#[derive(Debug, Clone)]
pub enum Cell {
    Str(String),
    Num(f64),
    Empty,
}

impl From<&str> for Cell {
    fn from(s: &str) -> Self {
        Cell::Str(s.to_string())
    }
}

impl From<String> for Cell {
    fn from(s: String) -> Self {
        Cell::Str(s)
    }
}

impl From<Option<String>> for Cell {
    fn from(s: Option<String>) -> Self {
        s.map_or(Cell::Empty, Cell::Str)
    }
}

impl From<u64> for Cell {
    fn from(n: u64) -> Self {
        Cell::Num(n as f64)
    }
}

impl From<i64> for Cell {
    fn from(n: i64) -> Self {
        Cell::Num(n as f64)
    }
}

pub struct Sheet {
    pub name: String,
    pub header: Vec<String>,
    pub rows: Vec<Vec<Cell>>,
    /// Header row gets bold style, freeze pane and autofilter.
    pub table: bool,
}

impl Sheet {
    pub fn table(name: &str, header: &[&str]) -> Self {
        Self {
            name: name.to_string(),
            header: header.iter().map(|s| s.to_string()).collect(),
            rows: Vec::new(),
            table: true,
        }
    }
}

/// Column letters for a zero-based index: 0 -> A, 25 -> Z, 26 -> AA.
pub fn col_name(mut idx: usize) -> String {
    let mut out = Vec::new();
    loop {
        out.push(b'A' + (idx % 26) as u8);
        if idx < 26 {
            break;
        }
        idx = idx / 26 - 1;
    }
    out.reverse();
    String::from_utf8(out).unwrap_or_default()
}

/// XML text escape. Characters XML 1.0 cannot carry (most C0 controls) are dropped.
fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for (i, ch) in s.chars().enumerate() {
        if i >= MAX_CELL_CHARS {
            break;
        }
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\t' | '\n' | '\r' => out.push(ch),
            c if (c as u32) < 0x20 => {}
            '\u{FFFE}' | '\u{FFFF}' => {}
            c => out.push(c),
        }
    }
    out
}

/// Sheet names: at most 31 characters, none of `[]:*?/\`, unique within the workbook.
fn sheet_name(raw: &str, used: &mut Vec<String>) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !matches!(c, '[' | ']' | ':' | '*' | '?' | '/' | '\\'))
        .take(31)
        .collect();
    let base = if cleaned.trim().is_empty() { "Sheet".to_string() } else { cleaned };
    let mut name = base.clone();
    let mut n = 2;
    while used.iter().any(|u| u.eq_ignore_ascii_case(&name)) {
        let suffix = format!(" {n}");
        name = format!("{}{}", base.chars().take(31 - suffix.len()).collect::<String>(), suffix);
        n += 1;
    }
    used.push(name.clone());
    name
}

fn cell_xml(out: &mut String, r: usize, c: usize, cell: &Cell, style: u8) {
    let reference = format!("{}{}", col_name(c), r);
    let s = if style > 0 { format!(" s=\"{style}\"") } else { String::new() };
    match cell {
        Cell::Str(v) => {
            out.push_str(&format!(
                "<c r=\"{reference}\" t=\"inlineStr\"{s}><is><t xml:space=\"preserve\">{}</t></is></c>",
                esc(v)
            ));
        }
        Cell::Num(n) if n.is_finite() => {
            out.push_str(&format!("<c r=\"{reference}\"{s}><v>{n}</v></c>"));
        }
        Cell::Num(_) | Cell::Empty => {}
    }
}

/// Display width estimate per column: the longest value, clamped to a readable range.
fn widths(sheet: &Sheet) -> Vec<f64> {
    let cols = sheet
        .rows
        .iter()
        .map(Vec::len)
        .chain(std::iter::once(sheet.header.len()))
        .max()
        .unwrap_or(0);
    (0..cols)
        .map(|c| {
            let header = sheet.header.get(c).map_or(0, |h| h.chars().count());
            let longest = sheet
                .rows
                .iter()
                .take(2000)
                .filter_map(|r| match r.get(c) {
                    Some(Cell::Str(s)) => Some(s.chars().count()),
                    Some(Cell::Num(n)) => Some(format!("{n}").len()),
                    _ => None,
                })
                .max()
                .unwrap_or(0);
            (header.max(longest) as f64 + 2.0).clamp(8.0, 60.0)
        })
        .collect()
}

fn sheet_xml(sheet: &Sheet) -> String {
    let mut x = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
         <worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">",
    );
    if sheet.table {
        x.push_str(
            "<sheetViews><sheetView workbookViewId=\"0\">\
             <pane ySplit=\"1\" topLeftCell=\"A2\" activePane=\"bottomLeft\" state=\"frozen\"/>\
             </sheetView></sheetViews>",
        );
    }
    let w = widths(sheet);
    if !w.is_empty() {
        x.push_str("<cols>");
        for (i, width) in w.iter().enumerate() {
            x.push_str(&format!(
                "<col min=\"{n}\" max=\"{n}\" width=\"{width:.1}\" customWidth=\"1\"/>",
                n = i + 1
            ));
        }
        x.push_str("</cols>");
    }
    x.push_str("<sheetData>");
    let header_style = if sheet.table { 1 } else { 0 };
    let mut r = 1;
    if !sheet.header.is_empty() {
        x.push_str("<row r=\"1\">");
        for (c, h) in sheet.header.iter().enumerate() {
            cell_xml(&mut x, 1, c, &Cell::Str(h.clone()), header_style);
        }
        x.push_str("</row>");
        r = 2;
    }
    for row in &sheet.rows {
        x.push_str(&format!("<row r=\"{r}\">"));
        for (c, cell) in row.iter().enumerate() {
            cell_xml(&mut x, r, c, cell, 0);
        }
        x.push_str("</row>");
        r += 1;
    }
    x.push_str("</sheetData>");
    if sheet.table && !sheet.header.is_empty() {
        let last_col = col_name(sheet.header.len() - 1);
        let last_row = (sheet.rows.len() + 1).max(1);
        x.push_str(&format!("<autoFilter ref=\"A1:{last_col}{last_row}\"/>"));
    }
    x.push_str("</worksheet>");
    x
}

const STYLES: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
<styleSheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">\
<fonts count=\"2\"><font><sz val=\"11\"/><name val=\"Calibri\"/></font>\
<font><b/><sz val=\"11\"/><name val=\"Calibri\"/></font></fonts>\
<fills count=\"3\"><fill><patternFill patternType=\"none\"/></fill>\
<fill><patternFill patternType=\"gray125\"/></fill>\
<fill><patternFill patternType=\"solid\"><fgColor rgb=\"FFE4E7EB\"/><bgColor indexed=\"64\"/></patternFill></fill></fills>\
<borders count=\"1\"><border><left/><right/><top/><bottom/><diagonal/></border></borders>\
<cellStyleXfs count=\"1\"><xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\"/></cellStyleXfs>\
<cellXfs count=\"2\"><xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\" xfId=\"0\"/>\
<xf numFmtId=\"0\" fontId=\"1\" fillId=\"2\" borderId=\"0\" xfId=\"0\" applyFont=\"1\" applyFill=\"1\"/></cellXfs>\
<cellStyles count=\"1\"><cellStyle name=\"Normal\" xfId=\"0\" builtinId=\"0\"/></cellStyles>\
</styleSheet>";

/// Serialize the sheets as an .xlsx workbook.
pub fn write_workbook(sheets: &[Sheet]) -> Result<Vec<u8>> {
    let mut used = Vec::new();
    let names: Vec<String> = sheets.iter().map(|s| sheet_name(&s.name, &mut used)).collect();

    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);

    let mut content_types = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
         <Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
         <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
         <Default Extension=\"xml\" ContentType=\"application/xml\"/>\
         <Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>\
         <Override PartName=\"/xl/styles.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml\"/>",
    );
    for i in 1..=sheets.len() {
        content_types.push_str(&format!(
            "<Override PartName=\"/xl/worksheets/sheet{i}.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>"
        ));
    }
    content_types.push_str("</Types>");
    zip.start_file("[Content_Types].xml", opts)?;
    zip.write_all(content_types.as_bytes())?;

    zip.start_file("_rels/.rels", opts)?;
    zip.write_all(
        b"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"xl/workbook.xml\"/>\
</Relationships>",
    )?;

    let mut workbook = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
         <workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" \
         xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\"><sheets>",
    );
    let mut rels = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
         <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">",
    );
    for (i, name) in names.iter().enumerate() {
        let n = i + 1;
        workbook.push_str(&format!(
            "<sheet name=\"{}\" sheetId=\"{n}\" r:id=\"rId{n}\"/>",
            esc(name)
        ));
        rels.push_str(&format!(
            "<Relationship Id=\"rId{n}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet{n}.xml\"/>"
        ));
    }
    let styles_id = sheets.len() + 1;
    rels.push_str(&format!(
        "<Relationship Id=\"rId{styles_id}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"styles.xml\"/>"
    ));
    workbook.push_str("</sheets></workbook>");
    rels.push_str("</Relationships>");

    zip.start_file("xl/workbook.xml", opts)?;
    zip.write_all(workbook.as_bytes())?;
    zip.start_file("xl/_rels/workbook.xml.rels", opts)?;
    zip.write_all(rels.as_bytes())?;
    zip.start_file("xl/styles.xml", opts)?;
    zip.write_all(STYLES.as_bytes())?;
    for (i, sheet) in sheets.iter().enumerate() {
        zip.start_file(format!("xl/worksheets/sheet{}.xml", i + 1), opts)?;
        zip.write_all(sheet_xml(sheet).as_bytes())?;
    }
    Ok(zip.finish()?.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn column_names() {
        assert_eq!(col_name(0), "A");
        assert_eq!(col_name(25), "Z");
        assert_eq!(col_name(26), "AA");
        assert_eq!(col_name(701), "ZZ");
        assert_eq!(col_name(702), "AAA");
    }

    #[test]
    fn workbook_has_parts_and_escapes_text() {
        let mut s = Sheet::table("Resources", &["Name", "Count"]);
        s.rows.push(vec![Cell::from("=HYPERLINK(\"x\")<&>\u{1}"), Cell::from(3u64)]);
        let bytes = write_workbook(&[s, Sheet::table("Resources", &["A"])]).unwrap();
        let mut zip = zip::ZipArchive::new(Cursor::new(bytes)).unwrap();
        for part in [
            "[Content_Types].xml",
            "_rels/.rels",
            "xl/workbook.xml",
            "xl/_rels/workbook.xml.rels",
            "xl/styles.xml",
            "xl/worksheets/sheet1.xml",
            "xl/worksheets/sheet2.xml",
        ] {
            assert!(zip.by_name(part).is_ok(), "missing {part}");
        }
        let mut sheet = String::new();
        zip.by_name("xl/worksheets/sheet1.xml")
            .unwrap()
            .read_to_string(&mut sheet)
            .unwrap();
        // A leading '=' stays text: inline string, no <f> formula element.
        assert!(sheet.contains("t=\"inlineStr\""));
        assert!(!sheet.contains("<f>"));
        assert!(sheet.contains("=HYPERLINK(&quot;x&quot;)&lt;&amp;&gt;</t>"));
        assert!(sheet.contains("<v>3</v>"));
        assert!(sheet.contains("<autoFilter ref=\"A1:B2\"/>"));
        let mut wb = String::new();
        zip.by_name("xl/workbook.xml").unwrap().read_to_string(&mut wb).unwrap();
        assert!(wb.contains("name=\"Resources\"") && wb.contains("name=\"Resources 2\""));
    }

    #[test]
    fn sheet_names_are_cleaned_and_capped() {
        let mut used = Vec::new();
        let n = sheet_name("a/b:c*d?e[f]g\\h and a very long tail beyond 31", &mut used);
        assert!(n.chars().count() <= 31);
        assert!(!n.contains(['/', ':', '*', '?', '[', ']', '\\']));
    }
}
