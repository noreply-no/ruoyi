//! 轻量 OOXML（.docx）生成：把中文 Markdown 报告/漏洞详情转换为 Word 文档。
//!
//! 不依赖第三方文档库：自带最小 ZIP（stored）打包器 + OOXML 段落/表格/代码块渲染，
//! 生成的 `.docx` 可被 Word / WPS / LibreOffice 正常打开。

fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// 最小 ZIP（stored，无压缩）打包器。
pub fn build_stored_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut central: Vec<u8> = Vec::new();
    for (name, data) in files {
        let offset = out.len() as u32;
        let crc = crc32(data);
        let name_bytes = name.as_bytes();
        // local file header
        put_u32(&mut out, 0x0403_4b50);
        put_u16(&mut out, 20);
        put_u16(&mut out, 0x0800); // UTF-8 flag
        put_u16(&mut out, 0); // stored
        put_u16(&mut out, 0); // time
        put_u16(&mut out, 0x21); // date 1980-01-01
        put_u32(&mut out, crc);
        put_u32(&mut out, data.len() as u32);
        put_u32(&mut out, data.len() as u32);
        put_u16(&mut out, name_bytes.len() as u16);
        put_u16(&mut out, 0);
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);
        // central directory header
        put_u32(&mut central, 0x0201_4b50);
        put_u16(&mut central, 20);
        put_u16(&mut central, 20);
        put_u16(&mut central, 0x0800);
        put_u16(&mut central, 0);
        put_u16(&mut central, 0);
        put_u16(&mut central, 0x21);
        put_u32(&mut central, crc);
        put_u32(&mut central, data.len() as u32);
        put_u32(&mut central, data.len() as u32);
        put_u16(&mut central, name_bytes.len() as u16);
        put_u16(&mut central, 0);
        put_u16(&mut central, 0);
        put_u16(&mut central, 0);
        put_u16(&mut central, 0);
        put_u32(&mut central, 0);
        put_u32(&mut central, offset);
        central.extend_from_slice(name_bytes);
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    put_u32(&mut out, 0x0605_4b50);
    put_u16(&mut out, 0);
    put_u16(&mut out, 0);
    put_u16(&mut out, files.len() as u16);
    put_u16(&mut out, files.len() as u16);
    put_u32(&mut out, cd_size);
    put_u32(&mut out, cd_offset);
    put_u16(&mut out, 0);
    out
}

/// 从 stored ZIP 中读取指定条目（测试与校验用）。
pub fn read_stored_entry(zip: &[u8], name: &str) -> Option<Vec<u8>> {
    let mut pos = 0usize;
    while pos + 30 <= zip.len() {
        if u32::from_le_bytes(zip[pos..pos + 4].try_into().ok()?) != 0x0403_4b50 {
            break;
        }
        let comp_size = u32::from_le_bytes(zip[pos + 18..pos + 22].try_into().ok()?) as usize;
        let name_len = u16::from_le_bytes(zip[pos + 26..pos + 28].try_into().ok()?) as usize;
        let extra_len = u16::from_le_bytes(zip[pos + 28..pos + 30].try_into().ok()?) as usize;
        let data_start = pos + 30 + name_len + extra_len;
        if data_start + comp_size > zip.len() {
            return None;
        }
        let entry_name = std::str::from_utf8(&zip[pos + 30..pos + 30 + name_len]).ok()?;
        if entry_name == name {
            return Some(zip[data_start..data_start + comp_size].to_vec());
        }
        pos = data_start + comp_size;
    }
    None
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn run_xml(text: &str, bold: bool, size_half_points: u32, color: &str, mono: bool) -> String {
    let font = if mono { "Consolas" } else { "Microsoft YaHei" };
    let mut rpr = String::new();
    if bold {
        rpr.push_str("<w:b/>");
    }
    if !color.is_empty() {
        rpr.push_str(&format!("<w:color w:val=\"{color}\"/>"));
    }
    rpr.push_str(&format!(
        "<w:rFonts w:ascii=\"{font}\" w:hAnsi=\"{font}\" w:eastAsia=\"Microsoft YaHei\"/><w:sz w:val=\"{size_half_points}\"/><w:szCs w:val=\"{size_half_points}\"/>"
    ));
    format!(
        "<w:r><w:rPr>{rpr}</w:rPr><w:t xml:space=\"preserve\">{}</w:t></w:r>",
        xml_escape(text)
    )
}

fn para_xml(
    text: &str,
    bold: bool,
    size: u32,
    color: &str,
    mono: bool,
    align: &str,
    shading: &str,
    indent: bool,
) -> String {
    let mut ppr = String::new();
    if !align.is_empty() {
        ppr.push_str(&format!("<w:jc w:val=\"{align}\"/>"));
    }
    if indent {
        ppr.push_str("<w:ind w:firstLine=\"420\"/>");
    }
    if !shading.is_empty() {
        ppr.push_str(&format!(
            "<w:shd w:val=\"clear\" w:color=\"auto\" w:fill=\"{shading}\"/>"
        ));
    }
    ppr.push_str("<w:spacing w:before=\"60\" w:after=\"60\" w:line=\"320\" w:lineRule=\"auto\"/>");
    format!(
        "<w:p><w:pPr>{ppr}</w:pPr>{}</w:p>",
        run_xml(text, bold, size, color, mono)
    )
}

fn table_xml(headers: &[String], rows: &[Vec<String>]) -> String {
    let border = "<w:tblBorders><w:top w:val=\"single\" w:sz=\"4\" w:color=\"BFBFBF\"/><w:left w:val=\"single\" w:sz=\"4\" w:color=\"BFBFBF\"/><w:bottom w:val=\"single\" w:sz=\"4\" w:color=\"BFBFBF\"/><w:right w:val=\"single\" w:sz=\"4\" w:color=\"BFBFBF\"/><w:insideH w:val=\"single\" w:sz=\"4\" w:color=\"BFBFBF\"/><w:insideV w:val=\"single\" w:sz=\"4\" w:color=\"BFBFBF\"/></w:tblBorders>";
    let mut out =
        format!("<w:tbl><w:tblPr><w:tblW w:w=\"5000\" w:type=\"pct\"/>{border}</w:tblPr>");
    if !headers.is_empty() {
        out.push_str("<w:tr><w:trPr><w:tblHeader/></w:trPr>");
        for h in headers {
            out.push_str(&format!(
                "<w:tc><w:tcPr><w:shd w:val=\"clear\" w:color=\"auto\" w:fill=\"E8EEF7\"/></w:tcPr><w:p>{}</w:p></w:tc>",
                run_xml(h, true, 21, "1F2D3D", false)
            ));
        }
        out.push_str("</w:tr>");
    }
    for row in rows {
        out.push_str("<w:tr>");
        for cell in row {
            out.push_str(&format!(
                "<w:tc><w:tcPr><w:shd w:val=\"clear\" w:color=\"auto\" w:fill=\"FFFFFF\"/></w:tcPr><w:p>{}</w:p></w:tc>",
                run_xml(cell, false, 20, "1F2D3D", false)
            ));
        }
        out.push_str("</w:tr>");
    }
    out.push_str("</w:tbl>");
    out
}

fn clean_inline(s: &str) -> String {
    s.replace("**", "").replace("`", "").replace("__", "")
}

fn markdown_body_xml(markdown: &str) -> String {
    let lines: Vec<&str> = markdown.lines().collect();
    let mut out = String::new();
    let mut i = 0usize;
    let mut in_code = false;
    let mut code_buf: Vec<String> = Vec::new();
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();
        if trimmed.starts_with("```") {
            if in_code {
                let text = code_buf.join("\n");
                out.push_str(&para_xml(
                    &text, false, 18, "1F2D3D", true, "", "F4F6FA", false,
                ));
                code_buf.clear();
                in_code = false;
            } else {
                in_code = true;
            }
            i += 1;
            continue;
        }
        if in_code {
            code_buf.push(line.to_string());
            i += 1;
            continue;
        }
        if trimmed.is_empty() {
            i += 1;
            continue;
        }
        // 表格：连续的 | 行
        if trimmed.starts_with('|') && trimmed.matches('|').count() >= 2 {
            let mut table_lines: Vec<&str> = Vec::new();
            while i < lines.len() && lines[i].trim().starts_with('|') {
                table_lines.push(lines[i].trim());
                i += 1;
            }
            let parse_cells = |l: &str| -> Vec<String> {
                l.trim_matches('|')
                    .split('|')
                    .map(|c| clean_inline(c.trim()))
                    .collect()
            };
            let mut rows: Vec<Vec<String>> = Vec::new();
            for tl in &table_lines {
                let cells = parse_cells(tl);
                if cells.iter().all(|c| {
                    !c.is_empty() && c.chars().all(|ch| ch == '-' || ch == ':' || ch == ' ')
                }) {
                    continue; // 分隔行
                }
                rows.push(cells);
            }
            if !rows.is_empty() {
                let headers = rows.remove(0);
                out.push_str(&table_xml(&headers, &rows));
                out.push_str(&para_xml("", false, 10, "", false, "", "", false));
            }
            continue;
        }
        // 标题
        let hashes = trimmed.chars().take_while(|c| *c == '#').count();
        if hashes >= 1 && trimmed.chars().nth(hashes) == Some(' ') {
            let text = clean_inline(trimmed[hashes + 1..].trim());
            if hashes == 1 {
                out.push_str(&para_xml(
                    &text, true, 36, "17335C", false, "center", "", false,
                ));
            } else if hashes == 2 {
                out.push_str(&para_xml(&text, true, 28, "17335C", false, "", "", false));
            } else {
                out.push_str(&para_xml(&text, true, 24, "1F2D3D", false, "", "", false));
            }
            i += 1;
            continue;
        }
        // 分隔线
        if trimmed.chars().all(|c| c == '-' || c == '—' || c == '*') && trimmed.len() >= 3 {
            out.push_str(&para_xml(
                "────────────────────────────",
                false,
                18,
                "9AA7B8",
                false,
                "center",
                "",
                false,
            ));
            i += 1;
            continue;
        }
        // 列表
        if let Some(rest) = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
        {
            out.push_str(&para_xml(
                &format!("• {}", clean_inline(rest)),
                false,
                21,
                "1F2D3D",
                false,
                "",
                "",
                false,
            ));
            i += 1;
            continue;
        }
        // 普通段落
        let text = clean_inline(trimmed);
        out.push_str(&para_xml(&text, false, 21, "1F2D3D", false, "", "", true));
        i += 1;
    }
    if in_code && !code_buf.is_empty() {
        out.push_str(&para_xml(
            &code_buf.join("\n"),
            false,
            18,
            "1F2D3D",
            true,
            "",
            "F4F6FA",
            false,
        ));
    }
    out
}

/// 将 Markdown 文本转换为 `.docx` 字节流。
pub fn markdown_to_docx(title: &str, markdown: &str) -> Vec<u8> {
    let content_types = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/><Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/><Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/><Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/></Types>"#;
    let rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/><Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/></Relationships>"#;
    let doc_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>"#;
    let styles = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Microsoft YaHei" w:hAnsi="Microsoft YaHei" w:eastAsia="Microsoft YaHei"/><w:sz w:val="21"/><w:lang w:val="en-US" w:eastAsia="zh-CN"/></w:rPr></w:rPrDefault><w:pPrDefault><w:pPr><w:spacing w:line="320" w:lineRule="auto"/></w:pPr></w:pPrDefault></w:docDefaults></w:styles>"#;
    let core = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>{}</dc:title><dc:creator>ruoyi</dc:creator></cp:coreProperties>"#,
        xml_escape(title)
    );
    let app = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"><Application>ruoyi（若依）</Application></Properties>"#;
    let body = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>{}<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1440" w:right="1300" w:bottom="1440" w:left="1300" w:header="851" w:footer="992"/></w:sectPr></w:body></w:document>"#,
        markdown_body_xml(markdown)
    );
    build_stored_zip(&[
        ("[Content_Types].xml", content_types.as_bytes()),
        ("_rels/.rels", rels.as_bytes()),
        ("docProps/core.xml", core.as_bytes()),
        ("docProps/app.xml", app.as_bytes()),
        ("word/_rels/document.xml.rels", doc_rels.as_bytes()),
        ("word/styles.xml", styles.as_bytes()),
        ("word/document.xml", body.as_bytes()),
    ])
}

/// 富文档块：用于带 Burp 风格截图的渗透报告 Word 生成。
pub enum DocxBlock {
    H1(String),
    H2(String),
    H3(String),
    P(String),
    Code(String),
    /// PNG 图片字节（嵌入 word/media/）
    Image(Vec<u8>),
}

fn png_dimensions(png: &[u8]) -> Option<(u32, u32)> {
    if png.len() < 24 || &png[..8] != b"\x89PNG\r\n\x1a\n" {
        return None;
    }
    let w = u32::from_be_bytes(png[16..20].try_into().ok()?);
    let h = u32::from_be_bytes(png[20..24].try_into().ok()?);
    if w == 0 || h == 0 { None } else { Some((w, h)) }
}

/// 将结构化块（标题/段落/代码块/图片）生成 `.docx` 字节流（支持嵌入 PNG 截图）。
pub fn blocks_to_docx(title: &str, blocks: &[DocxBlock]) -> Vec<u8> {
    let mut body = String::new();
    let mut media: Vec<Vec<u8>> = Vec::new();
    let mut img_rels = String::new();
    let mut img_idx = 0usize;
    for b in blocks {
        match b {
            DocxBlock::H1(t) => body.push_str(&para_xml(
                &clean_inline(t),
                true,
                36,
                "17335C",
                false,
                "center",
                "",
                false,
            )),
            DocxBlock::H2(t) => body.push_str(&para_xml(
                &clean_inline(t),
                true,
                28,
                "17335C",
                false,
                "",
                "",
                false,
            )),
            DocxBlock::H3(t) => body.push_str(&para_xml(
                &clean_inline(t),
                true,
                24,
                "1F2D3D",
                false,
                "",
                "",
                false,
            )),
            DocxBlock::P(t) => body.push_str(&para_xml(
                &clean_inline(t),
                false,
                21,
                "1F2D3D",
                false,
                "",
                "",
                true,
            )),
            DocxBlock::Code(t) => {
                // 代码块按行拆分为段落，避免单段超长导致 Word 排版溢出
                let mut n = 0usize;
                for line in t.lines().take(240) {
                    body.push_str(&para_xml(
                        line, false, 17, "1F2D3D", true, "", "F4F6FA", false,
                    ));
                    n += 1;
                }
                if n == 0 {
                    body.push_str(&para_xml(
                        "", false, 17, "1F2D3D", true, "", "F4F6FA", false,
                    ));
                }
            }
            DocxBlock::Image(png) => {
                let Some((w, h)) = png_dimensions(png) else {
                    continue;
                };
                img_idx += 1;
                let rid = format!("rIdImg{img_idx}");
                let fname = format!("image{img_idx}.png");
                media.push(png.clone());
                img_rels.push_str(&format!(
                    "<Relationship Id=\"{rid}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/image\" Target=\"media/{fname}\"/>"
                ));
                let max_w_emu: u64 = 5_760_000; // 6.0 英寸
                let mut cx = (w as u64) * 9525;
                let mut cy = (h as u64) * 9525;
                if cx > max_w_emu {
                    cy = cy * max_w_emu / cx;
                    cx = max_w_emu;
                }
                let drawing = format!(
                    "<w:drawing><wp:inline distT=\"0\" distB=\"0\" distL=\"0\" distR=\"0\"><wp:extent cx=\"{cx}\" cy=\"{cy}\"/><wp:docPr id=\"{id}\" name=\"Picture{id}\"/><a:graphic xmlns:a=\"http://schemas.openxmlformats.org/drawingml/2006/main\"><a:graphicData uri=\"http://schemas.openxmlformats.org/drawingml/2006/picture\"><pic:pic xmlns:pic=\"http://schemas.openxmlformats.org/drawingml/2006/picture\"><pic:nvPicPr><pic:cNvPr id=\"{id}\" name=\"Picture{id}\"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip r:embed=\"{rid}\"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill><pic:spPr><a:xfrm><a:off x=\"0\" y=\"0\"/><a:ext cx=\"{cx}\" cy=\"{cy}\"/></a:xfrm><a:prstGeom prst=\"rect\"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing>",
                    id = img_idx
                );
                body.push_str(&format!(
                    "<w:p><w:pPr><w:jc w:val=\"center\"/></w:pPr><w:r>{drawing}</w:r></w:p>"
                ));
            }
        }
    }
    let content_types = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="png" ContentType="image/png"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/><Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/><Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/><Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/></Types>"#;
    let rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/><Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/></Relationships>"#;
    let doc_rels = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"styles.xml\"/>{img_rels}</Relationships>"
    );
    let styles = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Microsoft YaHei" w:hAnsi="Microsoft YaHei" w:eastAsia="Microsoft YaHei"/><w:sz w:val="21"/><w:lang w:val="en-US" w:eastAsia="zh-CN"/></w:rPr></w:rPrDefault><w:pPrDefault><w:pPr><w:spacing w:line="320" w:lineRule="auto"/></w:pPr></w:pPrDefault></w:docDefaults></w:styles>"#;
    let core = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>{}</dc:title><dc:creator>ruoyi</dc:creator></cp:coreProperties>"#,
        xml_escape(title)
    );
    let app = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"><Application>ruoyi（若依）</Application></Properties>"#;
    let body_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"><w:body>{}<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1440" w:right="1300" w:bottom="1440" w:left="1300" w:header="851" w:footer="992"/></w:sectPr></w:body></w:document>"#,
        body
    );
    let mut files: Vec<(String, Vec<u8>)> = vec![
        (
            "[Content_Types].xml".to_string(),
            content_types.as_bytes().to_vec(),
        ),
        ("_rels/.rels".to_string(), rels.as_bytes().to_vec()),
        ("docProps/core.xml".to_string(), core.into_bytes()),
        ("docProps/app.xml".to_string(), app.as_bytes().to_vec()),
        (
            "word/_rels/document.xml.rels".to_string(),
            doc_rels.into_bytes(),
        ),
        ("word/styles.xml".to_string(), styles.as_bytes().to_vec()),
        ("word/document.xml".to_string(), body_xml.into_bytes()),
    ];
    for (i, png) in media.iter().enumerate() {
        files.push((format!("word/media/image{}.png", i + 1), png.clone()));
    }
    let refs: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    build_stored_zip(&refs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_to_docx_embeds_png_and_packets() {
        // 最小合法 PNG 头（1x1，仅用于尺寸解析与嵌入校验）
        let mut png = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
        png.extend_from_slice(&[0, 0, 0, 13, b'I', b'H', b'D', b'R']);
        png.extend_from_slice(&1u32.to_be_bytes());
        png.extend_from_slice(&1u32.to_be_bytes());
        png.extend_from_slice(&[8, 2, 0, 0, 0, 0, 0, 0, 0]);
        let blocks = vec![
            DocxBlock::H1("报告".into()),
            DocxBlock::H2("漏洞一".into()),
            DocxBlock::H3("步骤 1：GET https://example.com/a".into()),
            DocxBlock::Image(png),
            DocxBlock::P("HTTP 请求：".into()),
            DocxBlock::Code("GET /a HTTP/1.1\nHost: example.com".into()),
        ];
        let bytes = blocks_to_docx("测试报告", &blocks);
        let doc = read_stored_entry(&bytes, "word/document.xml").expect("document.xml");
        let doc_s = String::from_utf8_lossy(&doc);
        assert!(doc_s.contains("<w:drawing>"), "drawing missing");
        assert!(doc_s.contains("HTTP 请求"));
        assert!(read_stored_entry(&bytes, "word/media/image1.png").is_some());
        let rels = read_stored_entry(&bytes, "word/_rels/document.xml.rels").unwrap();
        assert!(String::from_utf8_lossy(&rels).contains("rIdImg1"));
        let ct = read_stored_entry(&bytes, "[Content_Types].xml").unwrap();
        assert!(String::from_utf8_lossy(&ct).contains("image/png"));
    }

    #[test]
    fn docx_contains_valid_zip_and_document_xml() {
        let md = "# 示例渗透测试报告\n\n## 一、测试概述\n\n本次测试共确认 2 个漏洞。\n\n| 等级 | 数量 |\n| --- | --- |\n| 高危 | 1 |\n\n```\nGET /api/users?userId=2\n```\n\n- 修复建议：增加归属校验\n";
        let bytes = markdown_to_docx("示例渗透测试报告", md);
        assert_eq!(&bytes[..4], b"PK\x03\x04");
        let doc = read_stored_entry(&bytes, "word/document.xml").expect("document.xml present");
        let xml = String::from_utf8(doc).unwrap();
        assert!(xml.contains("示例渗透测试报告"));
        assert!(xml.contains("本次测试共确认 2 个漏洞"));
        assert!(xml.contains("<w:tbl>"));
        assert!(xml.contains("GET /api/users?userId=2"));
        assert!(xml.contains("修复建议：增加归属校验"));
        assert!(read_stored_entry(&bytes, "word/styles.xml").is_some());
        assert!(read_stored_entry(&bytes, "[Content_Types].xml").is_some());
    }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn inline_md(s: &str) -> String {
    let esc = html_escape(s);
    // 行内代码 `code`
    let mut out = String::new();
    let mut parts = esc.split('`');
    let mut code = false;
    while let Some(p) = parts.next() {
        if code {
            out.push_str("<code>");
            out.push_str(p);
            out.push_str("</code>");
        } else {
            // 粗体 **x**
            let mut rest = p.to_string();
            while let Some(a) = rest.find("**") {
                let after = &rest[a + 2..];
                if let Some(b) = after.find("**") {
                    out.push_str(&rest[..a]);
                    out.push_str("<strong>");
                    out.push_str(&after[..b]);
                    out.push_str("</strong>");
                    rest = after[b + 2..].to_string();
                } else {
                    break;
                }
            }
            out.push_str(&rest);
        }
        code = !code;
    }
    out
}

/// 轻量 Markdown → 独立 HTML 文档（标题/段落/列表/引用/代码块/表格分隔线/行内粗体与代码），用于报告 HTML/PDF 导出。
pub fn markdown_to_html(title: &str, markdown: &str) -> String {
    let mut body = String::new();
    let mut in_code = false;
    let mut in_ul = false;
    let mut in_ol = false;
    let close_lists = |body: &mut String, in_ul: &mut bool, in_ol: &mut bool| {
        if *in_ul {
            body.push_str("</ul>\n");
            *in_ul = false;
        }
        if *in_ol {
            body.push_str("</ol>\n");
            *in_ol = false;
        }
    };
    for raw in markdown.lines() {
        let line = raw.trim_end();
        if line.trim_start().starts_with("```") {
            close_lists(&mut body, &mut in_ul, &mut in_ol);
            if in_code {
                body.push_str("</code></pre>\n");
                in_code = false;
            } else {
                body.push_str("<pre><code>");
                in_code = true;
            }
            continue;
        }
        if in_code {
            body.push_str(&html_escape(line));
            body.push('\n');
            continue;
        }
        let t = line.trim();
        if t.is_empty() {
            close_lists(&mut body, &mut in_ul, &mut in_ol);
            continue;
        }
        if let Some(rest) = t.strip_prefix("### ") {
            close_lists(&mut body, &mut in_ul, &mut in_ol);
            body.push_str(&format!("<h3>{}</h3>\n", inline_md(rest)));
        } else if let Some(rest) = t.strip_prefix("## ") {
            close_lists(&mut body, &mut in_ul, &mut in_ol);
            body.push_str(&format!("<h2>{}</h2>\n", inline_md(rest)));
        } else if let Some(rest) = t.strip_prefix("# ") {
            close_lists(&mut body, &mut in_ul, &mut in_ol);
            body.push_str(&format!("<h1>{}</h1>\n", inline_md(rest)));
        } else if let Some(rest) = t.strip_prefix("- ").or_else(|| t.strip_prefix("* ")) {
            if in_ol {
                body.push_str("</ol>\n");
                in_ol = false;
            }
            if !in_ul {
                body.push_str("<ul>\n");
                in_ul = true;
            }
            body.push_str(&format!("<li>{}</li>\n", inline_md(rest)));
        } else if let Some(rest) = t.strip_prefix("> ") {
            close_lists(&mut body, &mut in_ul, &mut in_ol);
            body.push_str(&format!("<blockquote>{}</blockquote>\n", inline_md(rest)));
        } else if t.starts_with("---") || t.starts_with("***") {
            close_lists(&mut body, &mut in_ul, &mut in_ol);
            body.push_str("<hr/>\n");
        } else {
            // 有序列表 `1. xxx`
            let mut is_ol = false;
            if let Some(pos) = t.find(". ") {
                if t[..pos].chars().all(|c| c.is_ascii_digit()) && pos > 0 {
                    is_ol = true;
                    let rest = &t[pos + 2..];
                    if in_ul {
                        body.push_str("</ul>\n");
                        in_ul = false;
                    }
                    if !in_ol {
                        body.push_str("<ol>\n");
                        in_ol = true;
                    }
                    body.push_str(&format!("<li>{}</li>\n", inline_md(rest)));
                }
            }
            if !is_ol {
                close_lists(&mut body, &mut in_ul, &mut in_ol);
                body.push_str(&format!("<p>{}</p>\n", inline_md(t)));
            }
        }
    }
    close_lists(&mut body, &mut in_ul, &mut in_ol);
    if in_code {
        body.push_str("</code></pre>\n");
    }
    format!(
        "<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"/><title>{}</title><style>body{{font-family:-apple-system,Segoe UI,Microsoft YaHei,sans-serif;max-width:920px;margin:32px auto;padding:0 20px;line-height:1.7;color:#1f2937}}h1,h2,h3{{color:#111827}}code{{background:#f3f4f6;padding:1px 5px;border-radius:4px}}pre{{background:#111827;color:#e5e7eb;padding:14px;border-radius:8px;overflow:auto}}pre code{{background:transparent;color:inherit;padding:0}}blockquote{{border-left:4px solid #d1d5db;margin:8px 0;padding:4px 12px;color:#4b5563}}table{{border-collapse:collapse}}td,th{{border:1px solid #d1d5db;padding:6px 10px}}</style></head><body><h1>{}</h1>{}</body></html>",
        html_escape(title),
        html_escape(title),
        body
    )
}

#[cfg(test)]
mod html_tests {
    use super::markdown_to_html;

    #[test]
    fn markdown_html_basic() {
        let html = markdown_to_html(
            "测试 <报告>",
            "# 标题\n\n段落 **加粗** 与 `code`\n\n- 项1\n- 项2\n\n```\n<x>\n```\n\n1. 第一\n2. 第二",
        );
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("测试 &lt;报告&gt;"));
        assert!(html.contains("<h1>标题</h1>"));
        assert!(html.contains("<strong>加粗</strong>"));
        assert!(html.contains("<code>code</code>"));
        assert!(html.contains("<ul>"));
        assert!(html.contains("<li>项1</li>"));
        assert!(html.contains("<pre><code>&lt;x&gt;"));
        assert!(html.contains("<ol>"));
        assert!(html.contains("<li>第一</li>"));
    }
}
