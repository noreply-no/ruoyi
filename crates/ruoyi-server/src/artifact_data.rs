//! 结构化数据附件在线查看（对齐 `artifact_data_preview`）：
//! JSON / JSONL / CSV / TSV / 纯文本 → 结构化预览；`.gz` 自动解包；`.zip` 列出条目清单。
//! 限额：读入 ≤20MB、表格最多 100 行、文本最多 200 行、单值最多 300 字符，超出标记 truncated，原文仍可下载。

use serde_json::{Map, Value, json};
use std::io::Read;

pub const MAX_BYTES: usize = 20 << 20;
pub const MAX_ROWS: usize = 100;
pub const MAX_LINES: usize = 200;
pub const MAX_VALUE: usize = 300;
const MAX_COLUMNS: usize = 30;

/// 按文件名判断数据预览类型。
pub fn kind_for(name: &str) -> &'static str {
    let ext = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "gz" => "gz",
        "zip" => "zip",
        "json" => "json",
        "jsonl" | "ndjson" => "jsonl",
        "csv" => "csv",
        "tsv" => "tsv",
        _ => "text",
    }
}

fn clip_str(s: &str) -> String {
    let t = s.trim();
    let chars: Vec<char> = t.chars().collect();
    if chars.len() > MAX_VALUE {
        format!("{}…", chars[..MAX_VALUE].iter().collect::<String>())
    } else {
        t.to_string()
    }
}

fn clip_value(v: &Value) -> Value {
    match v {
        Value::String(s) => Value::String(clip_str(s)),
        Value::Null => Value::Null,
        other => Value::String(clip_str(&serde_json::to_string(other).unwrap_or_default())),
    }
}

fn text_preview(raw: &str) -> Value {
    let normalized = raw.replace("\r\n", "\n");
    let mut lines: Vec<&str> = normalized.split('\n').collect();
    while lines.last().map(|l| l.trim().is_empty()).unwrap_or(false) {
        lines.pop();
    }
    let total = lines.len();
    let truncated = total > MAX_LINES;
    let keep: Vec<&str> = lines.iter().take(MAX_LINES).copied().collect();
    json!({
        "type": "text",
        "totalRows": total,
        "truncated": truncated,
        "text": keep.join("\n")
    })
}

/// 把数组元素摊成表格：列取前 100 条记录的键并集（最多 30 列，按字典序），单元格按列对齐。
fn items_to_table(items: &[Value]) -> (Vec<String>, Vec<Vec<Value>>) {
    let mut col_set: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for item in items {
        if let Some(obj) = item.as_object() {
            for k in obj.keys() {
                if col_set.len() < MAX_COLUMNS {
                    col_set.insert(k.clone());
                }
            }
        }
    }
    let cols: Vec<String> = col_set.into_iter().collect();
    let mut rows = Vec::with_capacity(items.len());
    for item in items {
        if let Some(obj) = item.as_object() {
            let mut row = Vec::with_capacity(cols.len());
            for c in &cols {
                row.push(obj.get(c).map(clip_value).unwrap_or(Value::Null));
            }
            rows.push(row);
        } else {
            rows.push(vec![clip_value(item)]);
        }
    }
    (cols, rows)
}

fn parse_json_preview(raw: &str) -> Value {
    let Ok(v) = serde_json::from_str::<Value>(raw.trim()) else {
        return text_preview(raw);
    };
    // API 信封下钻：{code,msg,data:[...]} 优先取 data/rows/list/result/records 作为行来源
    if let Some(obj) = v.as_object() {
        for key in ["data", "rows", "list", "result", "records"] {
            if let Some(arr) = obj.get(key).and_then(|x| x.as_array()) {
                if !arr.is_empty() {
                    let total = arr.len();
                    let take = arr.iter().take(MAX_ROWS).cloned().collect::<Vec<_>>();
                    let (cols, rows) = items_to_table(&take);
                    return json!({
                        "type": "json",
                        "totalRows": total,
                        "truncated": total > MAX_ROWS,
                        "columns": cols,
                        "rows": rows,
                        "envelope": key
                    });
                }
            }
        }
    }
    match &v {
        Value::Array(arr) => {
            let total = arr.len();
            let take = arr.iter().take(MAX_ROWS).cloned().collect::<Vec<_>>();
            let (cols, rows) = items_to_table(&take);
            json!({
                "type": "json",
                "totalRows": total,
                "truncated": total > MAX_ROWS,
                "columns": cols,
                "rows": rows
            })
        }
        Value::Object(obj) => {
            let mut keys: Vec<String> = obj.keys().cloned().collect();
            keys.sort();
            let cells: Vec<Value> = keys
                .iter()
                .map(|k| obj.get(k).map(clip_value).unwrap_or(Value::Null))
                .collect();
            json!({
                "type": "json",
                "totalRows": 1,
                "truncated": false,
                "columns": keys,
                "rows": [cells]
            })
        }
        other => json!({
            "type": "json",
            "totalRows": 1,
            "truncated": false,
            "columns": ["value"],
            "rows": [[clip_value(other)]]
        }),
    }
}

fn parse_jsonl_preview(raw: &str) -> Value {
    let normalized = raw.replace("\r\n", "\n");
    let mut total = 0usize;
    let mut truncated = false;
    let mut items: Vec<Value> = Vec::new();
    for line in normalized.split('\n') {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        total += 1;
        if items.len() >= MAX_ROWS {
            truncated = true;
            continue;
        }
        match serde_json::from_str::<Value>(t) {
            Ok(v) => items.push(v),
            Err(_) => items.push(Value::String(t.to_string())),
        }
    }
    let (cols, rows) = items_to_table(&items);
    json!({
        "type": "jsonl",
        "totalRows": total,
        "truncated": truncated,
        "columns": cols,
        "rows": rows
    })
}

/// 轻量 CSV/TSV 解析：支持双引号包裹、`""` 转义与引号内换行/分隔符；LazyQuotes 宽松处理。
fn parse_delimited(raw: &str, sep: char) -> Option<Vec<Vec<String>>> {
    let mut records: Vec<Vec<String>> = Vec::new();
    let mut record: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    field.push('"');
                    chars.next();
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
        } else if c == '"' && field.is_empty() {
            in_quotes = true;
        } else if c == sep {
            record.push(std::mem::take(&mut field));
        } else if c == '\n' {
            record.push(std::mem::take(&mut field));
            records.push(std::mem::take(&mut record));
        } else if c == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            record.push(std::mem::take(&mut field));
            records.push(std::mem::take(&mut record));
        } else {
            field.push(c);
        }
    }
    if !field.is_empty() || !record.is_empty() {
        record.push(field);
        records.push(record);
    }
    // 丢弃末尾完全空白的行
    while records
        .last()
        .map(|r| r.iter().all(|c| c.trim().is_empty()))
        .unwrap_or(false)
    {
        records.pop();
    }
    if records.is_empty() {
        None
    } else {
        Some(records)
    }
}

fn parse_csv_preview(raw: &str, kind: &str) -> Value {
    let sep = if kind == "tsv" { '\t' } else { ',' };
    let Some(records) = parse_delimited(raw, sep) else {
        return text_preview(raw);
    };
    if records.is_empty() {
        return text_preview(raw);
    }
    let columns: Vec<Value> = records[0]
        .iter()
        .map(|c| Value::String(c.trim().to_string()))
        .collect();
    let body = &records[1..];
    let total = body.len();
    let truncated = total > MAX_ROWS;
    let rows: Vec<Vec<Value>> = body
        .iter()
        .take(MAX_ROWS)
        .map(|rec| rec.iter().map(|c| Value::String(clip_str(c))).collect())
        .collect();
    json!({
        "type": "csv",
        "totalRows": total,
        "truncated": truncated,
        "columns": columns,
        "rows": rows
    })
}

/// 解析 zip 中央目录条目清单（不依赖额外 crate）：返回 文件名/大小/修改时间 表格；非法 zip 返回 None。
pub fn parse_zip_listing(bytes: &[u8]) -> Option<Value> {
    let mut rows: Vec<Vec<Value>> = Vec::new();
    let mut total = 0usize;
    let mut truncated = false;
    let mut pos = 0usize;
    while pos + 46 <= bytes.len() {
        if u32::from_le_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
            != 0x0201_4b50
        {
            pos += 1;
            continue;
        }
        let mod_time = u16::from_le_bytes([bytes[pos + 12], bytes[pos + 13]]);
        let mod_date = u16::from_le_bytes([bytes[pos + 14], bytes[pos + 15]]);
        let uncompressed = u32::from_le_bytes([
            bytes[pos + 24],
            bytes[pos + 25],
            bytes[pos + 26],
            bytes[pos + 27],
        ]) as u64;
        let name_len = u16::from_le_bytes([bytes[pos + 28], bytes[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[pos + 30], bytes[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([bytes[pos + 32], bytes[pos + 33]]) as usize;
        if pos + 46 + name_len > bytes.len() {
            break;
        }
        let name = String::from_utf8_lossy(&bytes[pos + 46..pos + 46 + name_len]).to_string();
        total += 1;
        if rows.len() < MAX_ROWS {
            let year = ((mod_date >> 9) & 0x7f) as u32 + 1980;
            let month = ((mod_date >> 5) & 0x0f) as u32;
            let day = (mod_date & 0x1f) as u32;
            let hour = ((mod_time >> 11) & 0x1f) as u32;
            let minute = ((mod_time >> 5) & 0x3f) as u32;
            let mtime = format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}");
            rows.push(vec![
                Value::String(name),
                Value::String(fmt_bytes(uncompressed)),
                Value::String(mtime),
            ]);
        } else {
            truncated = true;
        }
        pos += 46 + name_len + extra_len + comment_len;
    }
    if total == 0 {
        return None;
    }
    Some(json!({
        "type": "zip",
        "totalRows": total,
        "truncated": truncated,
        "columns": ["文件名", "大小", "修改时间"],
        "rows": rows
    }))
}

fn fmt_bytes(n: u64) -> String {
    if n >= 1 << 20 {
        format!("{:.1}MB", n as f64 / (1 << 20) as f64)
    } else if n >= 1 << 10 {
        format!("{:.1}KB", n as f64 / (1 << 10) as f64)
    } else {
        format!("{n}B")
    }
}

/// 解包与解析：返回 (文本内容, 内层文件名, 可选 zip 清单结果)。
pub fn expand_bytes(name: &str, bytes: &[u8]) -> Result<(String, String, Option<Value>), String> {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".gz") {
        let mut dec = flate2::read::GzDecoder::new(bytes);
        let mut out = Vec::new();
        let mut limited = (&mut dec).take((MAX_BYTES + 1) as u64);
        limited
            .read_to_end(&mut out)
            .map_err(|e| format!("gzip 解包失败: {e}"))?;
        if out.len() > MAX_BYTES {
            out.truncate(MAX_BYTES);
        }
        let inner = name[..name.len() - 3].to_string();
        return Ok((String::from_utf8_lossy(&out).to_string(), inner, None));
    }
    if lower.ends_with(".zip") {
        if let Some(list) = parse_zip_listing(bytes) {
            return Ok((String::new(), name.to_string(), Some(list)));
        }
    }
    let text = String::from_utf8_lossy(bytes).to_string();
    Ok((text, name.to_string(), None))
}

pub fn parse_preview(kind: &str, raw: &str) -> Value {
    match kind {
        "json" => parse_json_preview(raw),
        "jsonl" => parse_jsonl_preview(raw),
        "csv" | "tsv" => parse_csv_preview(raw, kind),
        _ => text_preview(raw),
    }
}

/// 构造完整响应负载（附加附件元信息）。
pub fn build_response(
    name: &str,
    kind: &str,
    bound_finding: Option<i64>,
    total_size: i64,
    raw_name: &str,
    bytes: &[u8],
) -> Value {
    let mut expand_err: Option<String> = None;
    let (text, inner, zip_res) = match expand_bytes(raw_name, bytes) {
        Ok(v) => v,
        Err(e) => {
            expand_err = Some(e);
            (
                String::from_utf8_lossy(bytes).to_string(),
                raw_name.to_string(),
                None,
            )
        }
    };
    let mut res = match zip_res {
        Some(z) => z,
        None => parse_preview(kind_for(&inner), &text),
    };
    if let Some(obj) = res.as_object_mut() {
        obj.insert("name".into(), json!(name));
        obj.insert("kind".into(), json!(kind));
        obj.insert("boundFinding".into(), json!(bound_finding));
        obj.insert("totalSize".into(), json!(total_size));
        obj.insert("innerName".into(), json!(inner));
        if let Some(e) = expand_err {
            obj.insert("error".into(), json!(e));
        }
    }
    res
}

/// 供对象存储/zip 导出等场景复用的 JSON 对象转 Map（避免 dead_code 警告）。
#[allow(dead_code)]
fn _unused(_: Map<String, Value>) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_array_and_envelope() {
        let r = parse_preview("json", r#"[{"a":1,"b":"x"},{"a":2,"c":true}]"#);
        assert_eq!(r["type"], "json");
        assert_eq!(r["totalRows"], 2);
        assert_eq!(r["columns"], json!(["a", "b", "c"]));
        assert_eq!(r["rows"][0], json!(["1", "x", null]));
        assert_eq!(r["rows"][1], json!(["2", null, "true"]));

        let env = parse_preview(
            "json",
            r#"{"code":0,"data":[{"id":1},{"id":2}],"msg":"ok"}"#,
        );
        assert_eq!(env["envelope"], "data");
        assert_eq!(env["totalRows"], 2);
        assert_eq!(env["columns"], json!(["id"]));

        let obj = parse_preview("json", r#"{"b":2,"a":1}"#);
        assert_eq!(obj["totalRows"], 1);
        assert_eq!(obj["columns"], json!(["a", "b"]));

        let bad = parse_preview("json", "not-json");
        assert_eq!(bad["type"], "text");
    }

    #[test]
    fn jsonl_csv_tsv_text() {
        let jl = parse_preview("jsonl", "{\"a\":1,\"b\":2}\n\n{\"a\":3,\"b\":4}\n");
        assert_eq!(jl["type"], "jsonl");
        assert_eq!(jl["totalRows"], 2);
        assert_eq!(jl["rows"][1], json!(["3", "4"]));

        let csv = parse_preview(
            "csv",
            "name,note\n\"alice\",\"a,b\"\n\"bob\",\"say \"\"hi\"\"\"\n",
        );
        assert_eq!(csv["type"], "csv");
        assert_eq!(csv["totalRows"], 2);
        assert_eq!(csv["columns"], json!(["name", "note"]));
        assert_eq!(csv["rows"][0], json!(["alice", "a,b"]));
        assert_eq!(csv["rows"][1], json!(["bob", "say \"hi\""]));

        let tsv = parse_preview("tsv", "k\tv\nx\t1\n");
        assert_eq!(tsv["columns"], json!(["k", "v"]));
        assert_eq!(tsv["rows"][0], json!(["x", "1"]));

        let txt = parse_preview("text", "line1\r\nline2\r\n\r\n");
        assert_eq!(txt["type"], "text");
        assert_eq!(txt["totalRows"], 2);
        assert_eq!(txt["text"], "line1\nline2");
    }

    #[test]
    fn zip_listing_and_gzip_expand() {
        let zip = ruoyi_domain::build_stored_zip(&[("a.txt", b"hello"), ("dir/b.json", b"{}")]);
        let r = parse_zip_listing(&zip).expect("zip listing");
        assert_eq!(r["type"], "zip");
        assert_eq!(r["totalRows"], 2);
        assert_eq!(r["columns"], json!(["文件名", "大小", "修改时间"]));
        assert_eq!(r["rows"][0][0], "a.txt");
        assert_eq!(r["rows"][0][1], "5B");
        // 非法 zip 回退为文本
        let (text, inner, z) = expand_bytes("bad.zip", b"not a zip").unwrap();
        assert!(z.is_none());
        assert_eq!(inner, "bad.zip");
        assert_eq!(text, "not a zip");
        // gzip 解包
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write;
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"{\"x\":1}").unwrap();
        let gz = enc.finish().unwrap();
        let (text, inner, z) = expand_bytes("data.json.gz", &gz).unwrap();
        assert!(z.is_none());
        assert_eq!(inner, "data.json");
        assert_eq!(text, "{\"x\":1}");
        assert_eq!(
            parse_preview(kind_for(&inner), &text)["columns"],
            json!(["x"])
        );
    }
}
