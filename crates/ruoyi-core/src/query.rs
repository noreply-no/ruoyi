//! 若依通用分页查询参数解析。
//!
//! 查询串形态（来自 `ruoyi-api.md` §1.3）：
//! `?pageNum=1&pageSize=10&orderByColumn=createTime&isAsc=desc&params[beginTime]=...`

use std::collections::HashMap;

#[derive(Debug, Clone, Default)]
pub struct PageQuery {
    pub page_num: usize,
    pub page_size: usize,
    pub order_by_column: Option<String>,
    pub is_asc: Option<String>,
    pub begin_time: Option<String>,
    pub end_time: Option<String>,
    /// 其余过滤字段（原样保留）
    pub filters: HashMap<String, String>,
}

impl PageQuery {
    /// 从 axum 的 `Query<HashMap<String, String>>` 解析。
    pub fn from_map(map: &HashMap<String, String>) -> Self {
        let get = |k: &str| {
            map.get(k)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        let page_num = get("pageNum")
            .and_then(|v| v.parse().ok())
            .unwrap_or(1)
            .max(1);
        let page_size = get("pageSize")
            .and_then(|v| v.parse().ok())
            .unwrap_or(10)
            .clamp(1, 500);
        let mut filters = HashMap::new();
        for (k, v) in map {
            if matches!(
                k.as_str(),
                "pageNum"
                    | "pageSize"
                    | "orderByColumn"
                    | "isAsc"
                    | "params[beginTime]"
                    | "params[endTime]"
            ) {
                continue;
            }
            if !v.trim().is_empty() {
                filters.insert(k.clone(), v.trim().to_string());
            }
        }
        Self {
            page_num,
            page_size,
            order_by_column: get("orderByColumn"),
            is_asc: get("isAsc"),
            begin_time: get("params[beginTime]"),
            end_time: get("params[endTime]"),
            filters,
        }
    }

    pub fn offset(&self) -> i64 {
        ((self.page_num.saturating_sub(1)) * self.page_size) as i64
    }

    pub fn limit(&self) -> i64 {
        self.page_size as i64
    }

    pub fn filter(&self, key: &str) -> Option<&str> {
        self.filters.get(key).map(|s| s.as_str())
    }

    /// 生成安全的 `ORDER BY` 片段：仅允许白名单内的「驼峰 -> 列名」映射，
    /// 避免 SQL 注入。未命中白名单时回退到 `default`。
    pub fn order_clause(&self, allowed: &[(&str, &str)], default: &str) -> String {
        let Some(col) = self.order_by_column.as_deref() else {
            return default.to_string();
        };
        let mapped = allowed
            .iter()
            .find(|(camel, _)| *camel == col)
            .map(|(_, sql)| *sql);
        match mapped {
            Some(sql_col) => {
                let dir = match self.is_asc.as_deref() {
                    Some(v)
                        if v.eq_ignore_ascii_case("asc") || v.eq_ignore_ascii_case("ascending") =>
                    {
                        "ASC"
                    }
                    _ => "DESC",
                };
                format!("{sql_col} {dir}")
            }
            None => default.to_string(),
        }
    }

    /// 将驼峰列名转下划线（若依 `orderByColumn` 语义），并校验只含字母数字下划线。
    pub fn snake_order_clause(&self, allowed_cols: &[&str], default: &str) -> String {
        let Some(col) = self.order_by_column.as_deref() else {
            return default.to_string();
        };
        let snake = camel_to_snake(col);
        if !snake.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return default.to_string();
        }
        if !allowed_cols.iter().any(|c| *c == snake) {
            return default.to_string();
        }
        let dir = match self.is_asc.as_deref() {
            Some(v) if v.eq_ignore_ascii_case("asc") || v.eq_ignore_ascii_case("ascending") => {
                "ASC"
            }
            _ => "DESC",
        };
        format!("{snake} {dir}")
    }
}

pub fn camel_to_snake(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for (i, ch) in s.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ruoyi_pagination() {
        let mut m = HashMap::new();
        m.insert("pageNum".to_string(), "2".to_string());
        m.insert("pageSize".to_string(), "20".to_string());
        m.insert("params[beginTime]".to_string(), "2026-01-01".to_string());
        m.insert("userName".to_string(), "admin".to_string());
        m.insert("orderByColumn".to_string(), "createTime".to_string());
        m.insert("isAsc".to_string(), "asc".to_string());
        let q = PageQuery::from_map(&m);
        assert_eq!(q.page_num, 2);
        assert_eq!(q.page_size, 20);
        assert_eq!(q.offset(), 20);
        assert_eq!(q.filter("userName"), Some("admin"));
        assert_eq!(q.begin_time.as_deref(), Some("2026-01-01"));
        assert_eq!(
            q.snake_order_clause(&["create_time"], "create_time DESC"),
            "create_time ASC"
        );
        assert_eq!(camel_to_snake("createTime"), "create_time");
    }
}
