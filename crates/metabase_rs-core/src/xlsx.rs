use crate::engine::{DatasetResponse, ExportOptions};
use crate::error::QueryError;
use crate::security::sanitize_spreadsheet_cell;
use serde_json::Value;
use std::io::Write;

const CONTENT_TYPES_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>
</Types>"#;

const ROOT_RELS_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#;

const WORKBOOK_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="Query Result" sheetId="1" r:id="rId1"/>
  </sheets>
</workbook>"#;

const WORKBOOK_RELS_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>"#;

const STYLES_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <fonts count="2">
    <font><sz val="11"/><name val="Calibri"/></font>
    <font><b/><sz val="11"/><name val="Calibri"/></font>
  </fonts>
  <fills count="2">
    <fill><patternFill patternType="none"/></fill>
    <fill><patternFill patternType="gray125"/></fill>
  </fills>
  <borders count="1">
    <border><left/><right/><top/><bottom/><diagonal/></border>
  </borders>
  <cellStyleXfs count="1">
    <xf numFmtId="0" fontId="0" fillId="0" borderId="0"/>
  </cellStyleXfs>
  <cellXfs count="2">
    <xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>
    <xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/>
  </cellXfs>
</styleSheet>"#;

/// Export a `DatasetResponse` as a minimal, valid OpenXML `.xlsx` archive (matching
/// Metabase `/api/dataset/xlsx`) with formula-injection neutralization enabled by default.
/// Output bytes are 100% deterministic.
pub fn write_dataset_xlsx<W: Write>(
    dataset: &DatasetResponse,
    writer: &mut W,
) -> Result<(), QueryError> {
    write_dataset_xlsx_with_options(dataset, writer, ExportOptions::default())
}

/// Export a `DatasetResponse` as OpenXML `.xlsx` with explicit `ExportOptions`.
pub fn write_dataset_xlsx_with_options<W: Write>(
    dataset: &DatasetResponse,
    writer: &mut W,
    options: ExportOptions,
) -> Result<(), QueryError> {
    let sheet_xml = build_sheet_xml(dataset, options);
    let entries: [(&str, &[u8]); 6] = [
        ("[Content_Types].xml", CONTENT_TYPES_XML.as_bytes()),
        ("_rels/.rels", ROOT_RELS_XML.as_bytes()),
        ("xl/workbook.xml", WORKBOOK_XML.as_bytes()),
        ("xl/_rels/workbook.xml.rels", WORKBOOK_RELS_XML.as_bytes()),
        ("xl/styles.xml", STYLES_XML.as_bytes()),
        ("xl/worksheets/sheet1.xml", sheet_xml.as_bytes()),
    ];
    write_zip_store(&entries, writer)
}

pub fn dataset_to_xlsx(dataset: &DatasetResponse) -> Result<Vec<u8>, QueryError> {
    dataset_to_xlsx_with_options(dataset, ExportOptions::default())
}

pub fn dataset_to_xlsx_with_options(
    dataset: &DatasetResponse,
    options: ExportOptions,
) -> Result<Vec<u8>, QueryError> {
    let mut buf = Vec::new();
    write_dataset_xlsx_with_options(dataset, &mut buf, options)?;
    Ok(buf)
}

/// Convert a 0-based column index to an Excel column label (`0 -> "A"`, `25 -> "Z"`, `26 -> "AA"`).
pub fn excel_col_letter(mut idx: usize) -> String {
    let mut chars = Vec::new();
    loop {
        let rem = idx % 26;
        chars.push((b'A' + (rem as u8)) as char);
        if idx < 26 {
            break;
        }
        idx = (idx / 26) - 1;
    }
    chars.into_iter().rev().collect()
}

fn build_sheet_xml(dataset: &DatasetResponse, options: ExportOptions) -> String {
    let mut xml = String::with_capacity(512 + dataset.data.rows.len() * 64);
    xml.push_str(r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#);
    xml.push_str(
        r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>"#,
    );

    // Header row (Row 1, bold style s="1")
    xml.push_str(r#"<row r="1">"#);
    for (col_idx, col) in dataset.data.cols.iter().enumerate() {
        let cell_ref = format!("{}1", excel_col_letter(col_idx));
        xml.push_str(&format!(r#"<c r="{cell_ref}" s="1" t="inlineStr"><is><t>"#));
        if options.neutralize_formulas {
            let safe = sanitize_spreadsheet_cell(&col.display_name);
            push_xml_escaped(&mut xml, &safe);
        } else {
            push_xml_escaped(&mut xml, &col.display_name);
        }
        xml.push_str("</t></is></c>");
    }
    xml.push_str("</row>");

    // Data rows (Row 2..N)
    for (row_offset, row) in dataset.data.rows.iter().enumerate() {
        let row_num = row_offset + 2;
        xml.push_str(&format!(r#"<row r="{row_num}">"#));
        for (col_idx, cell) in row.iter().enumerate() {
            let cell_ref = format!("{}{row_num}", excel_col_letter(col_idx));
            match cell {
                Value::Null => {}
                Value::Number(n) => {
                    xml.push_str(&format!(r#"<c r="{cell_ref}"><v>{n}</v></c>"#));
                }
                Value::Bool(b) => {
                    let v = if *b { "1" } else { "0" };
                    xml.push_str(&format!(r#"<c r="{cell_ref}" t="b"><v>{v}</v></c>"#));
                }
                Value::String(s) => {
                    xml.push_str(&format!(r#"<c r="{cell_ref}" t="inlineStr"><is><t>"#));
                    if options.neutralize_formulas {
                        let safe = sanitize_spreadsheet_cell(s);
                        push_xml_escaped(&mut xml, &safe);
                    } else {
                        push_xml_escaped(&mut xml, s);
                    }
                    xml.push_str("</t></is></c>");
                }
                other => {
                    let s = other.to_string();
                    xml.push_str(&format!(r#"<c r="{cell_ref}" t="inlineStr"><is><t>"#));
                    if options.neutralize_formulas {
                        let safe = sanitize_spreadsheet_cell(&s);
                        push_xml_escaped(&mut xml, &safe);
                    } else {
                        push_xml_escaped(&mut xml, &s);
                    }
                    xml.push_str("</t></is></c>");
                }
            }
        }
        xml.push_str("</row>");
    }

    xml.push_str("</sheetData></worksheet>");
    xml
}

fn push_xml_escaped(out: &mut String, input: &str) {
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' | '\n' | '\r' => out.push(ch),
            c if (c as u32) < 0x20 => {} // Strip illegal XML 1.0 control bytes
            c => out.push(c),
        }
    }
}

/// Standard IEEE 802.3 CRC-32 (polynomial `0xEDB88320`).
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

struct ZipEntryMeta {
    name: Vec<u8>,
    crc: u32,
    size: u32,
    local_offset: u32,
}

fn write_zip_store<W: Write>(entries: &[(&str, &[u8])], writer: &mut W) -> Result<(), QueryError> {
    let mut offset: u32 = 0;
    let mut metas = Vec::with_capacity(entries.len());

    // Deterministic DOS timestamp: 2025-01-01 00:00:00
    let dos_time: u16 = 0x0000;
    let dos_date: u16 = 0x5A21;
    let flags: u16 = 0x0800; // UTF-8 filename flag

    for &(name, data) in entries {
        let name_bytes = name.as_bytes();
        let name_len = u16::try_from(name_bytes.len())
            .map_err(|_| QueryError::Serialization("ZIP entry name too long".into()))?;
        let data_len = u32::try_from(data.len())
            .map_err(|_| QueryError::Serialization("ZIP entry exceeds 4 GiB limit".into()))?;
        let crc = crc32(data);

        let mut header = Vec::with_capacity(30 + name_bytes.len());
        header.extend_from_slice(&0x0403_4b50u32.to_le_bytes()); // Local file header signature
        header.extend_from_slice(&20u16.to_le_bytes()); // Version needed (2.0)
        header.extend_from_slice(&flags.to_le_bytes()); // General purpose bit flag
        header.extend_from_slice(&0u16.to_le_bytes()); // Compression method: 0 (Store)
        header.extend_from_slice(&dos_time.to_le_bytes());
        header.extend_from_slice(&dos_date.to_le_bytes());
        header.extend_from_slice(&crc.to_le_bytes());
        header.extend_from_slice(&data_len.to_le_bytes());
        header.extend_from_slice(&data_len.to_le_bytes());
        header.extend_from_slice(&name_len.to_le_bytes());
        header.extend_from_slice(&0u16.to_le_bytes()); // Extra field length
        header.extend_from_slice(name_bytes);

        writer
            .write_all(&header)
            .map_err(|e| QueryError::Io(e.to_string()))?;
        writer
            .write_all(data)
            .map_err(|e| QueryError::Io(e.to_string()))?;

        metas.push(ZipEntryMeta {
            name: name_bytes.to_vec(),
            crc,
            size: data_len,
            local_offset: offset,
        });

        let entry_bytes = u32::try_from(header.len())
            .map_err(|_| QueryError::Serialization("ZIP offset overflow".into()))?
            .checked_add(data_len)
            .ok_or_else(|| QueryError::Serialization("ZIP archive exceeds 4 GiB".into()))?;
        offset = offset
            .checked_add(entry_bytes)
            .ok_or_else(|| QueryError::Serialization("ZIP archive exceeds 4 GiB".into()))?;
    }

    let cd_offset = offset;
    let mut cd_buf = Vec::new();
    for meta in &metas {
        let name_len = u16::try_from(meta.name.len())
            .map_err(|_| QueryError::Serialization("ZIP entry name too long".into()))?;
        cd_buf.extend_from_slice(&0x0201_4b50u32.to_le_bytes()); // Central directory signature
        cd_buf.extend_from_slice(&20u16.to_le_bytes()); // Version made by
        cd_buf.extend_from_slice(&20u16.to_le_bytes()); // Version needed
        cd_buf.extend_from_slice(&flags.to_le_bytes());
        cd_buf.extend_from_slice(&0u16.to_le_bytes()); // Compression method: Store
        cd_buf.extend_from_slice(&dos_time.to_le_bytes());
        cd_buf.extend_from_slice(&dos_date.to_le_bytes());
        cd_buf.extend_from_slice(&meta.crc.to_le_bytes());
        cd_buf.extend_from_slice(&meta.size.to_le_bytes());
        cd_buf.extend_from_slice(&meta.size.to_le_bytes());
        cd_buf.extend_from_slice(&name_len.to_le_bytes());
        cd_buf.extend_from_slice(&0u16.to_le_bytes()); // Extra length
        cd_buf.extend_from_slice(&0u16.to_le_bytes()); // Comment length
        cd_buf.extend_from_slice(&0u16.to_le_bytes()); // Disk number start
        cd_buf.extend_from_slice(&0u16.to_le_bytes()); // Internal attrs
        cd_buf.extend_from_slice(&0u32.to_le_bytes()); // External attrs
        cd_buf.extend_from_slice(&meta.local_offset.to_le_bytes());
        cd_buf.extend_from_slice(&meta.name);
    }

    let cd_size = u32::try_from(cd_buf.len())
        .map_err(|_| QueryError::Serialization("ZIP central directory overflow".into()))?;
    let entry_count = u16::try_from(metas.len())
        .map_err(|_| QueryError::Serialization("too many ZIP entries".into()))?;

    writer
        .write_all(&cd_buf)
        .map_err(|e| QueryError::Io(e.to_string()))?;

    // End of Central Directory record
    let mut eocd = Vec::with_capacity(22);
    eocd.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes()); // Disk number
    eocd.extend_from_slice(&0u16.to_le_bytes()); // CD start disk
    eocd.extend_from_slice(&entry_count.to_le_bytes());
    eocd.extend_from_slice(&entry_count.to_le_bytes());
    eocd.extend_from_slice(&cd_size.to_le_bytes());
    eocd.extend_from_slice(&cd_offset.to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes()); // Comment length

    writer
        .write_all(&eocd)
        .map_err(|e| QueryError::Io(e.to_string()))?;
    Ok(())
}
