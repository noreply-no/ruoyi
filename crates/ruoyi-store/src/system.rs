//! 若依系统表 CRUD：用户、角色、菜单、部门、岗位、字典、参数、公告、日志、定时任务、代码生成。

use crate::db::{Db, StoreError, parse_ids};
use ruoyi_core::crypto::hash_password;
use ruoyi_core::query::PageQuery;
use ruoyi_core::time::now_string;
use serde_json::{Value, json};

struct Where {
    clauses: Vec<String>,
    params: Vec<Value>,
}

impl Where {
    fn new() -> Self {
        Self {
            clauses: vec![],
            params: vec![],
        }
    }
    fn push(&mut self, clause: &str, val: Value) {
        self.clauses.push(clause.to_string());
        if clause.contains('?') {
            self.params.push(val);
        }
    }
    fn sql(&self) -> String {
        if self.clauses.is_empty() {
            "1=1".into()
        } else {
            self.clauses.join(" AND ")
        }
    }
}

const USER_COLS: &str = "u.user_id AS userId, u.dept_id AS deptId, u.user_name AS userName, u.nick_name AS nickName, u.user_type AS userType, u.email, u.phonenumber, u.sex, u.avatar, u.status, u.del_flag AS delFlag, u.login_ip AS loginIp, u.login_date AS loginDate, u.create_by AS createBy, u.create_time AS createTime, u.update_by AS updateBy, u.update_time AS updateTime, u.remark, d.dept_name AS deptName";

const ROLE_COLS: &str = "r.role_id AS roleId, r.role_name AS roleName, r.role_key AS roleKey, r.role_sort AS roleSort, r.data_scope AS dataScope, r.status, r.del_flag AS delFlag, r.create_by AS createBy, r.create_time AS createTime, r.update_by AS updateBy, r.update_time AS updateTime, r.remark";

const MENU_COLS: &str = "m.menu_id AS menuId, m.menu_name AS menuName, m.parent_id AS parentId, m.order_num AS orderNum, m.path, m.component, m.query, m.is_frame AS isFrame, m.is_cache AS isCache, m.menu_type AS menuType, m.visible, m.status, m.perms, m.icon, m.create_by AS createBy, m.create_time AS createTime, m.update_by AS updateBy, m.update_time AS updateTime, m.remark";

const DEPT_COLS: &str = "d.dept_id AS deptId, d.parent_id AS parentId, d.ancestors, d.dept_name AS deptName, d.order_num AS orderNum, d.leader, d.phone, d.email, d.status, d.del_flag AS delFlag, d.create_by AS createBy, d.create_time AS createTime, d.update_by AS updateBy, d.update_time AS updateTime";

const POST_COLS: &str = "p.post_id AS postId, p.post_code AS postCode, p.post_name AS postName, p.post_sort AS postSort, p.status, p.create_by AS createBy, p.create_time AS createTime, p.update_by AS updateBy, p.update_time AS updateTime, p.remark";

const DICT_TYPE_COLS: &str = "t.dict_id AS dictId, t.dict_name AS dictName, t.dict_type AS dictType, t.status, t.create_by AS createBy, t.create_time AS createTime, t.update_by AS updateBy, t.update_time AS updateTime, t.remark";

const DICT_DATA_COLS: &str = "d.dict_code AS dictCode, d.dict_sort AS dictSort, d.dict_label AS dictLabel, d.dict_value AS dictValue, d.dict_type AS dictType, d.css_class AS cssClass, d.list_class AS listClass, d.is_default AS isDefault, d.status, d.create_by AS createBy, d.create_time AS createTime, d.update_by AS updateBy, d.update_time AS updateTime, d.remark";

const CONFIG_COLS: &str = "c.config_id AS configId, c.config_name AS configName, c.config_key AS configKey, c.config_value AS configValue, c.config_type AS configType, c.create_by AS createBy, c.create_time AS createTime, c.update_by AS updateBy, c.update_time AS updateTime, c.remark";

const NOTICE_COLS: &str = "n.notice_id AS noticeId, n.notice_title AS noticeTitle, n.notice_type AS noticeType, n.notice_content AS noticeContent, n.status, n.create_by AS createBy, n.create_time AS createTime, n.update_by AS updateBy, n.update_time AS updateTime, n.remark";

fn s(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string()
}
fn opt_s(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(|x| x.as_str()).map(|x| x.to_string())
}
fn i(v: &Value, key: &str) -> i64 {
    v.get(key).and_then(|x| x.as_i64()).unwrap_or(0)
}
fn str_list(v: &Value, key: &str) -> Vec<i64> {
    v.get(key)
        .and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| {
                    x.as_i64()
                        .or_else(|| x.as_str().and_then(|s| s.parse().ok()))
                })
                .collect()
        })
        .unwrap_or_default()
}

impl Db {
    // ==================== 用户 ====================
    pub fn list_users(&self, page: &PageQuery) -> Result<(Vec<Value>, i64), StoreError> {
        let mut w = Where::new();
        w.push("u.del_flag = '0'", json!(""));
        if let Some(v) = page.filter("userName") {
            w.push("u.user_name LIKE ?", json!(format!("%{v}%")));
        }
        if let Some(v) = page.filter("nickName") {
            w.push("u.nick_name LIKE ?", json!(format!("%{v}%")));
        }
        if let Some(v) = page.filter("phonenumber") {
            w.push("u.phonenumber LIKE ?", json!(format!("%{v}%")));
        }
        if let Some(v) = page.filter("status") {
            w.push("u.status = ?", json!(v));
        }
        if let Some(v) = page.filter("deptId").and_then(|x| x.parse::<i64>().ok()) {
            w.push("(u.dept_id = ? OR u.dept_id IN (SELECT dept_id FROM sys_dept WHERE ancestors LIKE ?))", json!(v));
            w.params.push(json!(format!("%,{v},%")));
        }
        if let Some(v) = &page.begin_time {
            w.push("u.create_time >= ?", json!(v));
        }
        if let Some(v) = &page.end_time {
            w.push("u.create_time <= ?", json!(format!("{v} 23:59:59")));
        }
        let total = self.query_i64(
            &format!("SELECT COUNT(*) FROM sys_user u WHERE {}", w.sql()),
            &w.params,
        )?;
        let order = page.snake_order_clause(
            &["user_id", "user_name", "create_time", "status"],
            "u.user_id ASC",
        );
        let sql = format!(
            "SELECT {USER_COLS} FROM sys_user u LEFT JOIN sys_dept d ON d.dept_id = u.dept_id WHERE {} ORDER BY {} LIMIT ? OFFSET ?",
            w.sql(),
            order
        );
        let mut params = w.params.clone();
        params.push(json!(page.limit()));
        params.push(json!(page.offset()));
        let rows = self.query_json(&sql, &params)?;
        let rows = self.attach_user_relations(rows)?;
        Ok((rows, total))
    }

    fn attach_user_relations(&self, rows: Vec<Value>) -> Result<Vec<Value>, StoreError> {
        let mut out = Vec::with_capacity(rows.len());
        for mut row in rows {
            let uid = row.get("userId").and_then(|x| x.as_i64()).unwrap_or(0);
            let dept_id = row.get("deptId").and_then(|x| x.as_i64()).unwrap_or(0);
            let dept_name = row.get("deptName").cloned().unwrap_or(json!(""));
            let roles = self.list_user_roles(uid)?;
            if let Some(obj) = row.as_object_mut() {
                obj.insert(
                    "dept".into(),
                    json!({ "deptId": dept_id, "deptName": dept_name }),
                );
                obj.insert("roles".into(), Value::Array(roles));
                obj.insert("admin".into(), Value::Bool(uid == 1));
            }
            out.push(row);
        }
        Ok(out)
    }

    pub fn get_user(&self, user_id: i64) -> Result<Option<Value>, StoreError> {
        let sql = format!(
            "SELECT {USER_COLS} FROM sys_user u LEFT JOIN sys_dept d ON d.dept_id = u.dept_id WHERE u.user_id = ? AND u.del_flag = '0'"
        );
        let Some(row) = self.query_one(&sql, &[json!(user_id)])? else {
            return Ok(None);
        };
        let mut rows = self.attach_user_relations(vec![row])?;
        let mut row = rows.pop().unwrap_or(Value::Null);
        if let Some(obj) = row.as_object_mut() {
            obj.insert("roleIds".into(), json!(self.list_user_role_ids(user_id)?));
            obj.insert("postIds".into(), json!(self.list_user_post_ids(user_id)?));
        }
        Ok(Some(row))
    }

    /// 认证用：返回含口令散列与状态的最小字段集。
    pub fn get_user_auth(&self, user_name: &str) -> Result<Option<Value>, StoreError> {
        self.query_one(
            "SELECT user_id AS userId, user_name AS userName, nick_name AS nickName, password, status, dept_id AS deptId, del_flag AS delFlag FROM sys_user WHERE user_name = ?",
            &[json!(user_name)],
        )
    }

    pub fn get_user_by_name(&self, user_name: &str) -> Result<Option<Value>, StoreError> {
        let row = self.query_one(
            "SELECT user_id AS userId FROM sys_user WHERE user_name = ? AND del_flag = '0'",
            &[json!(user_name)],
        )?;
        match row.and_then(|r| r.get("userId").and_then(|x| x.as_i64())) {
            Some(id) => self.get_user(id),
            None => Ok(None),
        }
    }

    pub fn create_user(&self, data: &Value, actor: &str) -> Result<i64, StoreError> {
        let now = now_string();
        let pwd = {
            let raw = s(data, "password");
            let raw = if raw.is_empty() {
                self.config_by_key("sys.user.initPassword")?
                    .unwrap_or_else(|| "123456".into())
            } else {
                raw
            };
            hash_password(&raw)
        };
        let user_id = self.insert(
            "sys_user",
            &[
                ("dept_id", data.get("deptId").cloned().unwrap_or(json!(103))),
                ("user_name", json!(s(data, "userName"))),
                (
                    "nick_name",
                    json!(if s(data, "nickName").is_empty() {
                        s(data, "userName")
                    } else {
                        s(data, "nickName")
                    }),
                ),
                ("user_type", json!("00")),
                ("email", json!(s(data, "email"))),
                ("phonenumber", json!(s(data, "phonenumber"))),
                (
                    "sex",
                    json!(if s(data, "sex").is_empty() {
                        "0".into()
                    } else {
                        s(data, "sex")
                    }),
                ),
                ("avatar", json!("")),
                ("password", json!(pwd)),
                (
                    "status",
                    json!(if s(data, "status").is_empty() {
                        "0".into()
                    } else {
                        s(data, "status")
                    }),
                ),
                ("del_flag", json!("0")),
                ("create_by", json!(actor)),
                ("create_time", json!(now)),
                ("remark", json!(s(data, "remark"))),
            ],
        )?;
        self.set_user_roles(user_id, &str_list(data, "roleIds"))?;
        self.set_user_posts(user_id, &str_list(data, "postIds"))?;
        Ok(user_id)
    }

    pub fn update_user(&self, data: &Value, actor: &str) -> Result<(), StoreError> {
        let user_id = i(data, "userId");
        let now = now_string();
        let mut cols: Vec<(&str, Value)> = vec![
            ("nick_name", json!(s(data, "nickName"))),
            ("email", json!(s(data, "email"))),
            ("phonenumber", json!(s(data, "phonenumber"))),
            ("sex", json!(s(data, "sex"))),
            ("status", json!(s(data, "status"))),
            ("update_by", json!(actor)),
            ("update_time", json!(now)),
            ("remark", json!(s(data, "remark"))),
        ];
        if let Some(d) = data.get("deptId") {
            cols.push(("dept_id", d.clone()));
        }
        if let Some(a) = data.get("avatar") {
            cols.push(("avatar", a.clone()));
        }
        self.update("sys_user", "user_id", user_id, &cols)?;
        if let Some(roles) = data.get("roleIds").and_then(|x| x.as_array()) {
            let ids: Vec<i64> = roles.iter().filter_map(|x| x.as_i64()).collect();
            self.set_user_roles(user_id, &ids)?;
        }
        if let Some(posts) = data.get("postIds").and_then(|x| x.as_array()) {
            let ids: Vec<i64> = posts.iter().filter_map(|x| x.as_i64()).collect();
            self.set_user_posts(user_id, &ids)?;
        }
        Ok(())
    }

    pub fn delete_users(&self, ids: &[i64]) -> Result<(), StoreError> {
        for id in ids {
            if *id == 1 {
                return Err(StoreError::Other("不允许删除超级管理员用户".into()));
            }
        }
        self.delete_ids("sys_user", "user_id", ids)?;
        for id in ids {
            self.delete_where("sys_user_role", "user_id = ?", &[json!(id)])?;
            self.delete_where("sys_user_post", "user_id = ?", &[json!(id)])?;
        }
        Ok(())
    }

    pub fn change_user_status(
        &self,
        user_id: i64,
        status: &str,
        actor: &str,
    ) -> Result<(), StoreError> {
        self.update(
            "sys_user",
            "user_id",
            user_id,
            &[
                ("status", json!(status)),
                ("update_by", json!(actor)),
                ("update_time", json!(now_string())),
            ],
        )?;
        Ok(())
    }

    pub fn reset_user_pwd(&self, user_id: i64, new_password: &str) -> Result<(), StoreError> {
        self.update(
            "sys_user",
            "user_id",
            user_id,
            &[
                ("password", json!(hash_password(new_password))),
                ("update_time", json!(now_string())),
            ],
        )?;
        Ok(())
    }

    pub fn update_user_password_hash(&self, user_id: i64, hash: &str) -> Result<(), StoreError> {
        self.update(
            "sys_user",
            "user_id",
            user_id,
            &[
                ("password", json!(hash)),
                ("update_time", json!(now_string())),
            ],
        )?;
        Ok(())
    }

    pub fn update_user_login(&self, user_id: i64, ip: &str) -> Result<(), StoreError> {
        self.update(
            "sys_user",
            "user_id",
            user_id,
            &[("login_ip", json!(ip)), ("login_date", json!(now_string()))],
        )?;
        Ok(())
    }

    pub fn update_user_profile(
        &self,
        user_id: i64,
        nick_name: &str,
        email: &str,
        phonenumber: &str,
        sex: &str,
    ) -> Result<(), StoreError> {
        self.update(
            "sys_user",
            "user_id",
            user_id,
            &[
                ("nick_name", json!(nick_name)),
                ("email", json!(email)),
                ("phonenumber", json!(phonenumber)),
                ("sex", json!(sex)),
                ("update_time", json!(now_string())),
            ],
        )?;
        Ok(())
    }

    pub fn set_user_avatar(&self, user_id: i64, avatar: &str) -> Result<(), StoreError> {
        self.update(
            "sys_user",
            "user_id",
            user_id,
            &[
                ("avatar", json!(avatar)),
                ("update_time", json!(now_string())),
            ],
        )?;
        Ok(())
    }

    pub fn set_user_roles(&self, user_id: i64, role_ids: &[i64]) -> Result<(), StoreError> {
        self.delete_where("sys_user_role", "user_id = ?", &[json!(user_id)])?;
        for rid in role_ids {
            self.insert(
                "sys_user_role",
                &[("user_id", json!(user_id)), ("role_id", json!(rid))],
            )?;
        }
        Ok(())
    }

    pub fn set_user_posts(&self, user_id: i64, post_ids: &[i64]) -> Result<(), StoreError> {
        self.delete_where("sys_user_post", "user_id = ?", &[json!(user_id)])?;
        for pid in post_ids {
            self.insert(
                "sys_user_post",
                &[("user_id", json!(user_id)), ("post_id", json!(pid))],
            )?;
        }
        Ok(())
    }

    pub fn list_user_roles(&self, user_id: i64) -> Result<Vec<Value>, StoreError> {
        self.query_json(
            "SELECT r.role_id AS roleId, r.role_name AS roleName, r.role_key AS roleKey, r.data_scope AS dataScope, r.status FROM sys_role r JOIN sys_user_role ur ON ur.role_id = r.role_id WHERE ur.user_id = ? AND r.del_flag = '0'",
            &[json!(user_id)],
        )
    }

    pub fn list_user_role_ids(&self, user_id: i64) -> Result<Vec<i64>, StoreError> {
        let rows = self.query_json(
            "SELECT role_id AS roleId FROM sys_user_role WHERE user_id = ?",
            &[json!(user_id)],
        )?;
        Ok(rows
            .iter()
            .filter_map(|r| r.get("roleId").and_then(|x| x.as_i64()))
            .collect())
    }

    pub fn list_user_post_ids(&self, user_id: i64) -> Result<Vec<i64>, StoreError> {
        let rows = self.query_json(
            "SELECT post_id AS postId FROM sys_user_post WHERE user_id = ?",
            &[json!(user_id)],
        )?;
        Ok(rows
            .iter()
            .filter_map(|r| r.get("postId").and_then(|x| x.as_i64()))
            .collect())
    }

    pub fn list_user_role_keys(&self, user_id: i64) -> Result<Vec<String>, StoreError> {
        let rows = self.query_json(
            "SELECT r.role_key AS roleKey FROM sys_role r JOIN sys_user_role ur ON ur.role_id = r.role_id WHERE ur.user_id = ? AND r.del_flag = '0' AND r.status = '0'",
            &[json!(user_id)],
        )?;
        Ok(rows
            .iter()
            .filter_map(|r| {
                r.get("roleKey")
                    .and_then(|x| x.as_str())
                    .map(|s| s.to_string())
            })
            .collect())
    }

    pub fn user_is_admin(&self, user_id: i64) -> Result<bool, StoreError> {
        let n = self.query_i64(
            "SELECT COUNT(*) FROM sys_user_role ur JOIN sys_role r ON r.role_id = ur.role_id WHERE ur.user_id = ? AND (r.role_id = 1 OR r.role_key = 'admin')",
            &[json!(user_id)],
        )?;
        Ok(n > 0 || user_id == 1)
    }

    /// 用户权限标识列表（菜单 perms 去重）；管理员返回 `*:*:*`。
    pub fn list_user_permissions(&self, user_id: i64) -> Result<Vec<String>, StoreError> {
        if self.user_is_admin(user_id)? {
            return Ok(vec!["*:*:*".into()]);
        }
        let rows = self.query_json(
            "SELECT DISTINCT m.perms AS perms FROM sys_menu m JOIN sys_role_menu rm ON rm.menu_id = m.menu_id JOIN sys_user_role ur ON ur.role_id = rm.role_id JOIN sys_role r ON r.role_id = ur.role_id WHERE ur.user_id = ? AND m.status = '0' AND r.status = '0' AND m.perms <> ''",
            &[json!(user_id)],
        )?;
        Ok(rows
            .iter()
            .filter_map(|r| {
                r.get("perms")
                    .and_then(|x| x.as_str())
                    .map(|s| s.to_string())
            })
            .collect())
    }

    pub fn list_user_menu_ids(&self, user_id: i64) -> Result<Vec<i64>, StoreError> {
        if self.user_is_admin(user_id)? {
            let rows = self.query_json("SELECT menu_id AS menuId FROM sys_menu WHERE menu_type IN ('M','C') AND status = '0'", &[])?;
            return Ok(rows
                .iter()
                .filter_map(|r| r.get("menuId").and_then(|x| x.as_i64()))
                .collect());
        }
        let rows = self.query_json(
            "SELECT DISTINCT m.menu_id AS menuId FROM sys_menu m JOIN sys_role_menu rm ON rm.menu_id = m.menu_id JOIN sys_user_role ur ON ur.role_id = rm.role_id JOIN sys_role r ON r.role_id = ur.role_id WHERE ur.user_id = ? AND m.menu_type IN ('M','C') AND m.status = '0' AND r.status = '0'",
            &[json!(user_id)],
        )?;
        Ok(rows
            .iter()
            .filter_map(|r| r.get("menuId").and_then(|x| x.as_i64()))
            .collect())
    }

    // ==================== 角色 ====================
    pub fn list_roles(&self, page: &PageQuery) -> Result<(Vec<Value>, i64), StoreError> {
        let mut w = Where::new();
        w.push("r.del_flag = '0'", json!(""));
        if let Some(v) = page.filter("roleName") {
            w.push("r.role_name LIKE ?", json!(format!("%{v}%")));
        }
        if let Some(v) = page.filter("roleKey") {
            w.push("r.role_key LIKE ?", json!(format!("%{v}%")));
        }
        if let Some(v) = page.filter("status") {
            w.push("r.status = ?", json!(v));
        }
        let sql_count = format!("SELECT COUNT(*) FROM sys_role r WHERE {}", w.sql());
        let total = self.query_i64(&sql_count, &w.params)?;
        let order =
            page.snake_order_clause(&["role_id", "role_sort", "create_time"], "r.role_sort ASC");
        let sql = format!(
            "SELECT {ROLE_COLS} FROM sys_role r WHERE {} ORDER BY {} LIMIT ? OFFSET ?",
            w.sql(),
            order
        );
        let mut params = w.params.clone();
        params.push(json!(page.limit()));
        params.push(json!(page.offset()));
        let rows = self.query_json(&sql, &params)?;
        Ok((rows, total))
    }

    pub fn get_role(&self, role_id: i64) -> Result<Option<Value>, StoreError> {
        let Some(mut row) = self.query_one(
            &format!("SELECT {ROLE_COLS} FROM sys_role r WHERE r.role_id = ? AND r.del_flag = '0'"),
            &[json!(role_id)],
        )?
        else {
            return Ok(None);
        };
        if let Some(obj) = row.as_object_mut() {
            obj.insert("menuIds".into(), json!(self.list_role_menu_ids(role_id)?));
            obj.insert("deptIds".into(), json!(self.list_role_dept_ids(role_id)?));
        }
        Ok(Some(row))
    }

    pub fn create_role(&self, data: &Value, actor: &str) -> Result<i64, StoreError> {
        let role_id = self.insert(
            "sys_role",
            &[
                ("role_name", json!(s(data, "roleName"))),
                ("role_key", json!(s(data, "roleKey"))),
                ("role_sort", json!(i(data, "roleSort"))),
                (
                    "data_scope",
                    json!(if s(data, "dataScope").is_empty() {
                        "1".into()
                    } else {
                        s(data, "dataScope")
                    }),
                ),
                (
                    "status",
                    json!(if s(data, "status").is_empty() {
                        "0".into()
                    } else {
                        s(data, "status")
                    }),
                ),
                ("del_flag", json!("0")),
                ("create_by", json!(actor)),
                ("create_time", json!(now_string())),
                ("remark", json!(s(data, "remark"))),
            ],
        )?;
        self.set_role_menus(role_id, &str_list(data, "menuIds"))?;
        self.set_role_depts(role_id, &str_list(data, "deptIds"))?;
        Ok(role_id)
    }

    pub fn update_role(&self, data: &Value, actor: &str) -> Result<(), StoreError> {
        let role_id = i(data, "roleId");
        self.update(
            "sys_role",
            "role_id",
            role_id,
            &[
                ("role_name", json!(s(data, "roleName"))),
                ("role_key", json!(s(data, "roleKey"))),
                ("role_sort", json!(i(data, "roleSort"))),
                ("status", json!(s(data, "status"))),
                (
                    "data_scope",
                    json!(if s(data, "dataScope").is_empty() {
                        "1".into()
                    } else {
                        s(data, "dataScope")
                    }),
                ),
                ("update_by", json!(actor)),
                ("update_time", json!(now_string())),
                ("remark", json!(s(data, "remark"))),
            ],
        )?;
        if let Some(menus) = data.get("menuIds").and_then(|x| x.as_array()) {
            let ids: Vec<i64> = menus.iter().filter_map(|x| x.as_i64()).collect();
            self.set_role_menus(role_id, &ids)?;
        }
        if let Some(depts) = data.get("deptIds").and_then(|x| x.as_array()) {
            let ids: Vec<i64> = depts.iter().filter_map(|x| x.as_i64()).collect();
            self.set_role_depts(role_id, &ids)?;
        }
        Ok(())
    }

    pub fn delete_roles(&self, ids: &[i64]) -> Result<(), StoreError> {
        for id in ids {
            if *id == 1 {
                return Err(StoreError::Other("不允许删除超级管理员角色".into()));
            }
        }
        self.delete_ids("sys_role", "role_id", ids)?;
        for id in ids {
            self.delete_where("sys_role_menu", "role_id = ?", &[json!(id)])?;
            self.delete_where("sys_role_dept", "role_id = ?", &[json!(id)])?;
            self.delete_where("sys_user_role", "role_id = ?", &[json!(id)])?;
        }
        Ok(())
    }

    pub fn change_role_status(
        &self,
        role_id: i64,
        status: &str,
        actor: &str,
    ) -> Result<(), StoreError> {
        self.update(
            "sys_role",
            "role_id",
            role_id,
            &[
                ("status", json!(status)),
                ("update_by", json!(actor)),
                ("update_time", json!(now_string())),
            ],
        )?;
        Ok(())
    }

    pub fn role_optionselect(&self) -> Result<Vec<Value>, StoreError> {
        self.query_json("SELECT role_id AS roleId, role_name AS roleName, role_key AS roleKey, role_sort AS roleSort, data_scope AS dataScope, status FROM sys_role WHERE del_flag = '0' ORDER BY role_sort ASC", &[])
    }

    pub fn list_role_menu_ids(&self, role_id: i64) -> Result<Vec<i64>, StoreError> {
        let rows = self.query_json(
            "SELECT menu_id AS menuId FROM sys_role_menu WHERE role_id = ?",
            &[json!(role_id)],
        )?;
        Ok(rows
            .iter()
            .filter_map(|r| r.get("menuId").and_then(|x| x.as_i64()))
            .collect())
    }

    pub fn set_role_menus(&self, role_id: i64, menu_ids: &[i64]) -> Result<(), StoreError> {
        self.delete_where("sys_role_menu", "role_id = ?", &[json!(role_id)])?;
        for mid in menu_ids {
            self.insert(
                "sys_role_menu",
                &[("role_id", json!(role_id)), ("menu_id", json!(mid))],
            )?;
        }
        Ok(())
    }

    pub fn list_role_dept_ids(&self, role_id: i64) -> Result<Vec<i64>, StoreError> {
        let rows = self.query_json(
            "SELECT dept_id AS deptId FROM sys_role_dept WHERE role_id = ?",
            &[json!(role_id)],
        )?;
        Ok(rows
            .iter()
            .filter_map(|r| r.get("deptId").and_then(|x| x.as_i64()))
            .collect())
    }

    pub fn set_role_depts(&self, role_id: i64, dept_ids: &[i64]) -> Result<(), StoreError> {
        self.delete_where("sys_role_dept", "role_id = ?", &[json!(role_id)])?;
        for did in dept_ids {
            self.insert(
                "sys_role_dept",
                &[("role_id", json!(role_id)), ("dept_id", json!(did))],
            )?;
        }
        Ok(())
    }

    pub fn update_role_data_scope(&self, data: &Value, actor: &str) -> Result<(), StoreError> {
        let role_id = i(data, "roleId");
        let scope = if s(data, "dataScope").is_empty() {
            "1".into()
        } else {
            s(data, "dataScope")
        };
        self.update(
            "sys_role",
            "role_id",
            role_id,
            &[
                ("data_scope", json!(scope)),
                ("update_by", json!(actor)),
                ("update_time", json!(now_string())),
            ],
        )?;
        let dept_ids: Vec<i64> = data
            .get("deptIds")
            .and_then(|x| x.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_i64()).collect())
            .unwrap_or_default();
        self.set_role_depts(role_id, &dept_ids)?;
        Ok(())
    }

    // ==================== 菜单 ====================
    pub fn list_menus(&self, page: &PageQuery) -> Result<Vec<Value>, StoreError> {
        let mut w = Where::new();
        w.push("1=1", json!(""));
        if let Some(v) = page.filter("menuName") {
            w.push("m.menu_name LIKE ?", json!(format!("%{v}%")));
        }
        if let Some(v) = page.filter("status") {
            w.push("m.status = ?", json!(v));
        }
        let sql = format!(
            "SELECT {MENU_COLS} FROM sys_menu m WHERE {} ORDER BY m.parent_id ASC, m.order_num ASC",
            w.sql()
        );
        self.query_json(&sql, &w.params)
    }

    pub fn get_menu(&self, menu_id: i64) -> Result<Option<Value>, StoreError> {
        self.query_one(
            &format!("SELECT {MENU_COLS} FROM sys_menu m WHERE m.menu_id = ?"),
            &[json!(menu_id)],
        )
    }

    pub fn create_menu(&self, data: &Value, actor: &str) -> Result<i64, StoreError> {
        self.insert(
            "sys_menu",
            &[
                ("menu_name", json!(s(data, "menuName"))),
                ("parent_id", json!(i(data, "parentId"))),
                ("order_num", json!(i(data, "orderNum"))),
                ("path", json!(s(data, "path"))),
                (
                    "component",
                    json!(opt_s(data, "component").unwrap_or_default()),
                ),
                ("query", json!(s(data, "query"))),
                ("is_frame", json!("1")),
                ("is_cache", json!("0")),
                (
                    "menu_type",
                    json!(if s(data, "menuType").is_empty() {
                        "C".into()
                    } else {
                        s(data, "menuType")
                    }),
                ),
                (
                    "visible",
                    json!(if s(data, "visible").is_empty() {
                        "0".into()
                    } else {
                        s(data, "visible")
                    }),
                ),
                (
                    "status",
                    json!(if s(data, "status").is_empty() {
                        "0".into()
                    } else {
                        s(data, "status")
                    }),
                ),
                ("perms", json!(s(data, "perms"))),
                (
                    "icon",
                    json!(if s(data, "icon").is_empty() {
                        "#".into()
                    } else {
                        s(data, "icon")
                    }),
                ),
                ("create_by", json!(actor)),
                ("create_time", json!(now_string())),
                ("remark", json!(s(data, "remark"))),
            ],
        )
    }

    pub fn update_menu(&self, data: &Value, actor: &str) -> Result<(), StoreError> {
        let menu_id = i(data, "menuId");
        self.update(
            "sys_menu",
            "menu_id",
            menu_id,
            &[
                ("menu_name", json!(s(data, "menuName"))),
                ("parent_id", json!(i(data, "parentId"))),
                ("order_num", json!(i(data, "orderNum"))),
                ("path", json!(s(data, "path"))),
                ("component", json!(s(data, "component"))),
                ("menu_type", json!(s(data, "menuType"))),
                ("visible", json!(s(data, "visible"))),
                ("status", json!(s(data, "status"))),
                ("perms", json!(s(data, "perms"))),
                ("icon", json!(s(data, "icon"))),
                ("update_by", json!(actor)),
                ("update_time", json!(now_string())),
                ("remark", json!(s(data, "remark"))),
            ],
        )?;
        Ok(())
    }

    pub fn delete_menu(&self, menu_id: i64) -> Result<(), StoreError> {
        let children = self.query_i64(
            "SELECT COUNT(*) FROM sys_menu WHERE parent_id = ?",
            &[json!(menu_id)],
        )?;
        if children > 0 {
            return Err(StoreError::Other("存在子菜单，不允许删除".into()));
        }
        let used = self.query_i64(
            "SELECT COUNT(*) FROM sys_role_menu WHERE menu_id = ?",
            &[json!(menu_id)],
        )?;
        if used > 0 {
            return Err(StoreError::Other("菜单已分配，不允许删除".into()));
        }
        self.delete_ids("sys_menu", "menu_id", &[menu_id])?;
        Ok(())
    }

    pub fn menu_tree_select(&self) -> Result<Vec<Value>, StoreError> {
        let rows = self.query_json("SELECT menu_id AS id, menu_name AS label, parent_id AS parentId, order_num AS orderNum FROM sys_menu WHERE status = '0' ORDER BY parent_id ASC, order_num ASC", &[])?;
        Ok(build_tree(rows, "id", "parentId", "children"))
    }

    // ==================== 部门 ====================
    pub fn list_depts(&self, page: &PageQuery) -> Result<Vec<Value>, StoreError> {
        let mut w = Where::new();
        w.push("d.del_flag = '0'", json!(""));
        if let Some(v) = page.filter("deptName") {
            w.push("d.dept_name LIKE ?", json!(format!("%{v}%")));
        }
        if let Some(v) = page.filter("status") {
            w.push("d.status = ?", json!(v));
        }
        if let Some(v) = page.filter("parentId") {
            w.push("d.parent_id = ?", json!(v));
        }
        let sql = format!(
            "SELECT {DEPT_COLS} FROM sys_dept d WHERE {} ORDER BY d.parent_id ASC, d.order_num ASC",
            w.sql()
        );
        self.query_json(&sql, &w.params)
    }

    pub fn get_dept(&self, dept_id: i64) -> Result<Option<Value>, StoreError> {
        self.query_one(
            &format!("SELECT {DEPT_COLS} FROM sys_dept d WHERE d.dept_id = ?"),
            &[json!(dept_id)],
        )
    }

    pub fn create_dept(&self, data: &Value, actor: &str) -> Result<i64, StoreError> {
        let parent_id = i(data, "parentId");
        let ancestors = match self.get_dept(parent_id)? {
            Some(p) => format!(
                "{},{}",
                p.get("ancestors").and_then(|x| x.as_str()).unwrap_or(""),
                parent_id
            ),
            None => "0".into(),
        };
        self.insert(
            "sys_dept",
            &[
                ("parent_id", json!(parent_id)),
                ("ancestors", json!(ancestors)),
                ("dept_name", json!(s(data, "deptName"))),
                ("order_num", json!(i(data, "orderNum"))),
                ("leader", json!(s(data, "leader"))),
                ("phone", json!(s(data, "phone"))),
                ("email", json!(s(data, "email"))),
                (
                    "status",
                    json!(if s(data, "status").is_empty() {
                        "0".into()
                    } else {
                        s(data, "status")
                    }),
                ),
                ("del_flag", json!("0")),
                ("create_by", json!(actor)),
                ("create_time", json!(now_string())),
            ],
        )
    }

    pub fn update_dept(&self, data: &Value, actor: &str) -> Result<(), StoreError> {
        let dept_id = i(data, "deptId");
        self.update(
            "sys_dept",
            "dept_id",
            dept_id,
            &[
                ("parent_id", json!(i(data, "parentId"))),
                ("dept_name", json!(s(data, "deptName"))),
                ("order_num", json!(i(data, "orderNum"))),
                ("leader", json!(s(data, "leader"))),
                ("phone", json!(s(data, "phone"))),
                ("email", json!(s(data, "email"))),
                ("status", json!(s(data, "status"))),
                ("update_by", json!(actor)),
                ("update_time", json!(now_string())),
            ],
        )?;
        Ok(())
    }

    pub fn delete_dept(&self, dept_id: i64) -> Result<(), StoreError> {
        let has_child = self.query_i64(
            "SELECT COUNT(*) FROM sys_dept WHERE parent_id = ? AND del_flag = '0'",
            &[json!(dept_id)],
        )?;
        if has_child > 0 {
            return Err(StoreError::Other("存在下级部门，不允许删除".into()));
        }
        let has_user = self.query_i64(
            "SELECT COUNT(*) FROM sys_user WHERE dept_id = ? AND del_flag = '0'",
            &[json!(dept_id)],
        )?;
        if has_user > 0 {
            return Err(StoreError::Other("部门存在用户，不允许删除".into()));
        }
        self.update("sys_dept", "dept_id", dept_id, &[("del_flag", json!("2"))])?;
        Ok(())
    }

    pub fn dept_tree_select(&self) -> Result<Vec<Value>, StoreError> {
        let rows = self.query_json("SELECT dept_id AS id, dept_name AS label, parent_id AS parentId, order_num AS orderNum FROM sys_dept WHERE del_flag = '0' AND status = '0' ORDER BY parent_id ASC, order_num ASC", &[])?;
        Ok(build_tree(rows, "id", "parentId", "children"))
    }

    // ==================== 岗位 ====================
    pub fn list_posts(&self, page: &PageQuery) -> Result<(Vec<Value>, i64), StoreError> {
        let mut w = Where::new();
        w.push("1=1", json!(""));
        if let Some(v) = page.filter("postCode") {
            w.push("p.post_code LIKE ?", json!(format!("%{v}%")));
        }
        if let Some(v) = page.filter("postName") {
            w.push("p.post_name LIKE ?", json!(format!("%{v}%")));
        }
        if let Some(v) = page.filter("status") {
            w.push("p.status = ?", json!(v));
        }
        let total = self.query_i64(
            &format!("SELECT COUNT(*) FROM sys_post p WHERE {}", w.sql()),
            &w.params,
        )?;
        let sql = format!(
            "SELECT {POST_COLS} FROM sys_post p WHERE {} ORDER BY p.post_sort ASC LIMIT ? OFFSET ?",
            w.sql()
        );
        let mut params = w.params.clone();
        params.push(json!(page.limit()));
        params.push(json!(page.offset()));
        Ok((self.query_json(&sql, &params)?, total))
    }

    pub fn get_post(&self, post_id: i64) -> Result<Option<Value>, StoreError> {
        self.query_one(
            &format!("SELECT {POST_COLS} FROM sys_post p WHERE p.post_id = ?"),
            &[json!(post_id)],
        )
    }

    pub fn create_post(&self, data: &Value, actor: &str) -> Result<i64, StoreError> {
        self.insert(
            "sys_post",
            &[
                ("post_code", json!(s(data, "postCode"))),
                ("post_name", json!(s(data, "postName"))),
                ("post_sort", json!(i(data, "postSort"))),
                (
                    "status",
                    json!(if s(data, "status").is_empty() {
                        "0".into()
                    } else {
                        s(data, "status")
                    }),
                ),
                ("create_by", json!(actor)),
                ("create_time", json!(now_string())),
                ("remark", json!(s(data, "remark"))),
            ],
        )
    }

    pub fn update_post(&self, data: &Value, actor: &str) -> Result<(), StoreError> {
        self.update(
            "sys_post",
            "post_id",
            i(data, "postId"),
            &[
                ("post_code", json!(s(data, "postCode"))),
                ("post_name", json!(s(data, "postName"))),
                ("post_sort", json!(i(data, "postSort"))),
                ("status", json!(s(data, "status"))),
                ("update_by", json!(actor)),
                ("update_time", json!(now_string())),
                ("remark", json!(s(data, "remark"))),
            ],
        )?;
        Ok(())
    }

    pub fn delete_posts(&self, ids: &[i64]) -> Result<(), StoreError> {
        self.delete_ids("sys_post", "post_id", ids)?;
        Ok(())
    }

    pub fn post_optionselect(&self) -> Result<Vec<Value>, StoreError> {
        self.query_json("SELECT post_id AS postId, post_name AS postName, post_code AS postCode, post_sort AS postSort, status FROM sys_post ORDER BY post_sort ASC", &[])
    }

    // ==================== 字典 ====================
    pub fn list_dict_types(&self, page: &PageQuery) -> Result<(Vec<Value>, i64), StoreError> {
        let mut w = Where::new();
        w.push("1=1", json!(""));
        if let Some(v) = page.filter("dictName") {
            w.push("t.dict_name LIKE ?", json!(format!("%{v}%")));
        }
        if let Some(v) = page.filter("dictType") {
            w.push("t.dict_type LIKE ?", json!(format!("%{v}%")));
        }
        if let Some(v) = page.filter("status") {
            w.push("t.status = ?", json!(v));
        }
        let total = self.query_i64(
            &format!("SELECT COUNT(*) FROM sys_dict_type t WHERE {}", w.sql()),
            &w.params,
        )?;
        let sql = format!(
            "SELECT {DICT_TYPE_COLS} FROM sys_dict_type t WHERE {} ORDER BY t.dict_id ASC LIMIT ? OFFSET ?",
            w.sql()
        );
        let mut params = w.params.clone();
        params.push(json!(page.limit()));
        params.push(json!(page.offset()));
        Ok((self.query_json(&sql, &params)?, total))
    }

    pub fn get_dict_type(&self, dict_id: i64) -> Result<Option<Value>, StoreError> {
        self.query_one(
            &format!("SELECT {DICT_TYPE_COLS} FROM sys_dict_type t WHERE t.dict_id = ?"),
            &[json!(dict_id)],
        )
    }

    pub fn create_dict_type(&self, data: &Value, actor: &str) -> Result<i64, StoreError> {
        self.insert(
            "sys_dict_type",
            &[
                ("dict_name", json!(s(data, "dictName"))),
                ("dict_type", json!(s(data, "dictType"))),
                (
                    "status",
                    json!(if s(data, "status").is_empty() {
                        "0".into()
                    } else {
                        s(data, "status")
                    }),
                ),
                ("create_by", json!(actor)),
                ("create_time", json!(now_string())),
                ("remark", json!(s(data, "remark"))),
            ],
        )
    }

    pub fn update_dict_type(&self, data: &Value, actor: &str) -> Result<(), StoreError> {
        self.update(
            "sys_dict_type",
            "dict_id",
            i(data, "dictId"),
            &[
                ("dict_name", json!(s(data, "dictName"))),
                ("dict_type", json!(s(data, "dictType"))),
                ("status", json!(s(data, "status"))),
                ("update_by", json!(actor)),
                ("update_time", json!(now_string())),
                ("remark", json!(s(data, "remark"))),
            ],
        )?;
        Ok(())
    }

    pub fn delete_dict_types(&self, ids: &[i64]) -> Result<(), StoreError> {
        self.delete_ids("sys_dict_type", "dict_id", ids)?;
        Ok(())
    }

    pub fn dict_type_optionselect(&self) -> Result<Vec<Value>, StoreError> {
        self.query_json("SELECT dict_id AS dictId, dict_name AS dictName, dict_type AS dictType FROM sys_dict_type ORDER BY dict_id ASC", &[])
    }

    pub fn list_dict_data(&self, page: &PageQuery) -> Result<(Vec<Value>, i64), StoreError> {
        let mut w = Where::new();
        w.push("1=1", json!(""));
        if let Some(v) = page.filter("dictType") {
            w.push("d.dict_type = ?", json!(v));
        }
        if let Some(v) = page.filter("dictLabel") {
            w.push("d.dict_label LIKE ?", json!(format!("%{v}%")));
        }
        if let Some(v) = page.filter("status") {
            w.push("d.status = ?", json!(v));
        }
        let total = self.query_i64(
            &format!("SELECT COUNT(*) FROM sys_dict_data d WHERE {}", w.sql()),
            &w.params,
        )?;
        let sql = format!(
            "SELECT {DICT_DATA_COLS} FROM sys_dict_data d WHERE {} ORDER BY d.dict_sort ASC LIMIT ? OFFSET ?",
            w.sql()
        );
        let mut params = w.params.clone();
        params.push(json!(page.limit()));
        params.push(json!(page.offset()));
        Ok((self.query_json(&sql, &params)?, total))
    }

    pub fn get_dict_data(&self, dict_code: i64) -> Result<Option<Value>, StoreError> {
        self.query_one(
            &format!("SELECT {DICT_DATA_COLS} FROM sys_dict_data d WHERE d.dict_code = ?"),
            &[json!(dict_code)],
        )
    }

    pub fn create_dict_data(&self, data: &Value, actor: &str) -> Result<i64, StoreError> {
        self.insert(
            "sys_dict_data",
            &[
                ("dict_sort", json!(i(data, "dictSort"))),
                ("dict_label", json!(s(data, "dictLabel"))),
                ("dict_value", json!(s(data, "dictValue"))),
                ("dict_type", json!(s(data, "dictType"))),
                ("css_class", json!(s(data, "cssClass"))),
                (
                    "list_class",
                    json!(if s(data, "listClass").is_empty() {
                        "primary".into()
                    } else {
                        s(data, "listClass")
                    }),
                ),
                (
                    "is_default",
                    json!(if s(data, "isDefault").is_empty() {
                        "N".into()
                    } else {
                        s(data, "isDefault")
                    }),
                ),
                (
                    "status",
                    json!(if s(data, "status").is_empty() {
                        "0".into()
                    } else {
                        s(data, "status")
                    }),
                ),
                ("create_by", json!(actor)),
                ("create_time", json!(now_string())),
                ("remark", json!(s(data, "remark"))),
            ],
        )
    }

    pub fn update_dict_data(&self, data: &Value, actor: &str) -> Result<(), StoreError> {
        self.update(
            "sys_dict_data",
            "dict_code",
            i(data, "dictCode"),
            &[
                ("dict_sort", json!(i(data, "dictSort"))),
                ("dict_label", json!(s(data, "dictLabel"))),
                ("dict_value", json!(s(data, "dictValue"))),
                ("dict_type", json!(s(data, "dictType"))),
                ("css_class", json!(s(data, "cssClass"))),
                ("list_class", json!(s(data, "listClass"))),
                ("is_default", json!(s(data, "isDefault"))),
                ("status", json!(s(data, "status"))),
                ("update_by", json!(actor)),
                ("update_time", json!(now_string())),
                ("remark", json!(s(data, "remark"))),
            ],
        )?;
        Ok(())
    }

    pub fn delete_dict_data(&self, ids: &[i64]) -> Result<(), StoreError> {
        self.delete_ids("sys_dict_data", "dict_code", ids)?;
        Ok(())
    }

    pub fn dict_data_by_type(&self, dict_type: &str) -> Result<Vec<Value>, StoreError> {
        self.query_json(
            &format!("SELECT {DICT_DATA_COLS} FROM sys_dict_data d WHERE d.dict_type = ? AND d.status = '0' ORDER BY d.dict_sort ASC"),
            &[json!(dict_type)],
        )
    }

    // ==================== 参数 ====================
    pub fn list_configs(&self, page: &PageQuery) -> Result<(Vec<Value>, i64), StoreError> {
        let mut w = Where::new();
        w.push("1=1", json!(""));
        if let Some(v) = page.filter("configName") {
            w.push("c.config_name LIKE ?", json!(format!("%{v}%")));
        }
        if let Some(v) = page.filter("configKey") {
            w.push("c.config_key LIKE ?", json!(format!("%{v}%")));
        }
        if let Some(v) = page.filter("configType") {
            w.push("c.config_type = ?", json!(v));
        }
        let total = self.query_i64(
            &format!("SELECT COUNT(*) FROM sys_config c WHERE {}", w.sql()),
            &w.params,
        )?;
        let sql = format!(
            "SELECT {CONFIG_COLS} FROM sys_config c WHERE {} ORDER BY c.config_id ASC LIMIT ? OFFSET ?",
            w.sql()
        );
        let mut params = w.params.clone();
        params.push(json!(page.limit()));
        params.push(json!(page.offset()));
        Ok((self.query_json(&sql, &params)?, total))
    }

    pub fn get_config(&self, config_id: i64) -> Result<Option<Value>, StoreError> {
        self.query_one(
            &format!("SELECT {CONFIG_COLS} FROM sys_config c WHERE c.config_id = ?"),
            &[json!(config_id)],
        )
    }

    pub fn create_config(&self, data: &Value, actor: &str) -> Result<i64, StoreError> {
        self.insert(
            "sys_config",
            &[
                ("config_name", json!(s(data, "configName"))),
                ("config_key", json!(s(data, "configKey"))),
                ("config_value", json!(s(data, "configValue"))),
                (
                    "config_type",
                    json!(if s(data, "configType").is_empty() {
                        "N".into()
                    } else {
                        s(data, "configType")
                    }),
                ),
                ("create_by", json!(actor)),
                ("create_time", json!(now_string())),
                ("remark", json!(s(data, "remark"))),
            ],
        )
    }

    pub fn update_config(&self, data: &Value, actor: &str) -> Result<(), StoreError> {
        self.update(
            "sys_config",
            "config_id",
            i(data, "configId"),
            &[
                ("config_name", json!(s(data, "configName"))),
                ("config_key", json!(s(data, "configKey"))),
                ("config_value", json!(s(data, "configValue"))),
                ("config_type", json!(s(data, "configType"))),
                ("update_by", json!(actor)),
                ("update_time", json!(now_string())),
                ("remark", json!(s(data, "remark"))),
            ],
        )?;
        Ok(())
    }

    pub fn delete_configs(&self, ids: &[i64]) -> Result<(), StoreError> {
        for id in ids {
            if let Some(row) = self.get_config(*id)? {
                if row.get("configType").and_then(|x| x.as_str()) == Some("Y") {
                    return Err(StoreError::Other("内置参数不允许删除".into()));
                }
            }
        }
        self.delete_ids("sys_config", "config_id", ids)?;
        Ok(())
    }

    pub fn config_by_key(&self, key: &str) -> Result<Option<String>, StoreError> {
        let row = self.query_one(
            "SELECT config_value AS v FROM sys_config WHERE config_key = ?",
            &[json!(key)],
        )?;
        Ok(row.and_then(|r| r.get("v").and_then(|x| x.as_str()).map(|s| s.to_string())))
    }

    // ==================== 公告 ====================
    pub fn list_notices(&self, page: &PageQuery) -> Result<(Vec<Value>, i64), StoreError> {
        let mut w = Where::new();
        w.push("1=1", json!(""));
        if let Some(v) = page.filter("noticeTitle") {
            w.push("n.notice_title LIKE ?", json!(format!("%{v}%")));
        }
        if let Some(v) = page.filter("noticeType") {
            w.push("n.notice_type = ?", json!(v));
        }
        if let Some(v) = page.filter("status") {
            w.push("n.status = ?", json!(v));
        }
        let total = self.query_i64(
            &format!("SELECT COUNT(*) FROM sys_notice n WHERE {}", w.sql()),
            &w.params,
        )?;
        let sql = format!(
            "SELECT {NOTICE_COLS} FROM sys_notice n WHERE {} ORDER BY n.notice_id DESC LIMIT ? OFFSET ?",
            w.sql()
        );
        let mut params = w.params.clone();
        params.push(json!(page.limit()));
        params.push(json!(page.offset()));
        Ok((self.query_json(&sql, &params)?, total))
    }

    pub fn get_notice(&self, notice_id: i64) -> Result<Option<Value>, StoreError> {
        self.query_one(
            &format!("SELECT {NOTICE_COLS} FROM sys_notice n WHERE n.notice_id = ?"),
            &[json!(notice_id)],
        )
    }

    pub fn create_notice(&self, data: &Value, actor: &str) -> Result<i64, StoreError> {
        self.insert(
            "sys_notice",
            &[
                ("notice_title", json!(s(data, "noticeTitle"))),
                (
                    "notice_type",
                    json!(if s(data, "noticeType").is_empty() {
                        "1".into()
                    } else {
                        s(data, "noticeType")
                    }),
                ),
                ("notice_content", json!(s(data, "noticeContent"))),
                (
                    "status",
                    json!(if s(data, "status").is_empty() {
                        "0".into()
                    } else {
                        s(data, "status")
                    }),
                ),
                ("create_by", json!(actor)),
                ("create_time", json!(now_string())),
                ("remark", json!(s(data, "remark"))),
            ],
        )
    }

    pub fn update_notice(&self, data: &Value, actor: &str) -> Result<(), StoreError> {
        self.update(
            "sys_notice",
            "notice_id",
            i(data, "noticeId"),
            &[
                ("notice_title", json!(s(data, "noticeTitle"))),
                ("notice_type", json!(s(data, "noticeType"))),
                ("notice_content", json!(s(data, "noticeContent"))),
                ("status", json!(s(data, "status"))),
                ("update_by", json!(actor)),
                ("update_time", json!(now_string())),
                ("remark", json!(s(data, "remark"))),
            ],
        )?;
        Ok(())
    }

    pub fn delete_notices(&self, ids: &[i64]) -> Result<(), StoreError> {
        self.delete_ids("sys_notice", "notice_id", ids)?;
        Ok(())
    }

    // ==================== 日志 ====================
    #[allow(clippy::too_many_arguments)]
    pub fn insert_oper_log(
        &self,
        title: &str,
        business_type: i64,
        method: &str,
        request_method: &str,
        oper_name: &str,
        dept_name: &str,
        oper_url: &str,
        oper_ip: &str,
        oper_param: &str,
        json_result: &str,
        status: i64,
        error_msg: &str,
        cost_time: i64,
    ) -> Result<i64, StoreError> {
        self.insert(
            "sys_oper_log",
            &[
                ("title", json!(title)),
                ("business_type", json!(business_type)),
                ("method", json!(method)),
                ("request_method", json!(request_method)),
                ("operator_type", json!(1)),
                ("oper_name", json!(oper_name)),
                ("dept_name", json!(dept_name)),
                ("oper_url", json!(oper_url)),
                ("oper_ip", json!(oper_ip)),
                ("oper_location", json!("内网IP")),
                ("oper_param", json!(oper_param)),
                ("json_result", json!(json_result)),
                ("status", json!(status)),
                ("error_msg", json!(error_msg)),
                ("oper_time", json!(now_string())),
                ("cost_time", json!(cost_time)),
            ],
        )
    }

    pub fn list_oper_logs(&self, page: &PageQuery) -> Result<(Vec<Value>, i64), StoreError> {
        let mut w = Where::new();
        w.push("1=1", json!(""));
        if let Some(v) = page.filter("title") {
            w.push("title LIKE ?", json!(format!("%{v}%")));
        }
        if let Some(v) = page.filter("operName") {
            w.push("oper_name LIKE ?", json!(format!("%{v}%")));
        }
        if let Some(v) = page.filter("status") {
            w.push("status = ?", json!(v.parse::<i64>().unwrap_or(0)));
        }
        if let Some(v) = &page.begin_time {
            w.push("oper_time >= ?", json!(v));
        }
        if let Some(v) = &page.end_time {
            w.push("oper_time <= ?", json!(format!("{v} 23:59:59")));
        }
        let total = self.query_i64(
            &format!("SELECT COUNT(*) FROM sys_oper_log WHERE {}", w.sql()),
            &w.params,
        )?;
        let sql = format!(
            "SELECT oper_id AS operId, title, business_type AS businessType, method, request_method AS requestMethod, operator_type AS operatorType, oper_name AS operName, dept_name AS deptName, oper_url AS operUrl, oper_ip AS operIp, oper_location AS operLocation, oper_param AS operParam, json_result AS jsonResult, status, error_msg AS errorMsg, oper_time AS operTime, cost_time AS costTime FROM sys_oper_log WHERE {} ORDER BY oper_id DESC LIMIT ? OFFSET ?",
            w.sql()
        );
        let mut params = w.params.clone();
        params.push(json!(page.limit()));
        params.push(json!(page.offset()));
        Ok((self.query_json(&sql, &params)?, total))
    }

    pub fn delete_oper_logs(&self, ids: &[i64]) -> Result<(), StoreError> {
        self.delete_ids("sys_oper_log", "oper_id", ids)?;
        Ok(())
    }

    pub fn clean_oper_logs(&self) -> Result<u64, StoreError> {
        self.execute("DELETE FROM sys_oper_log", &[])
    }

    pub fn insert_login_info(
        &self,
        user_name: &str,
        ipaddr: &str,
        browser: &str,
        os: &str,
        status: &str,
        msg: &str,
    ) -> Result<i64, StoreError> {
        self.insert(
            "sys_logininfor",
            &[
                ("user_name", json!(user_name)),
                ("ipaddr", json!(ipaddr)),
                ("login_location", json!("内网IP")),
                ("browser", json!(browser)),
                ("os", json!(os)),
                ("status", json!(status)),
                ("msg", json!(msg)),
                ("login_time", json!(now_string())),
            ],
        )
    }

    pub fn list_login_infos(&self, page: &PageQuery) -> Result<(Vec<Value>, i64), StoreError> {
        let mut w = Where::new();
        w.push("1=1", json!(""));
        if let Some(v) = page.filter("userName") {
            w.push("user_name LIKE ?", json!(format!("%{v}%")));
        }
        if let Some(v) = page.filter("ipaddr") {
            w.push("ipaddr LIKE ?", json!(format!("%{v}%")));
        }
        if let Some(v) = page.filter("status") {
            w.push("status = ?", json!(v));
        }
        if let Some(v) = &page.begin_time {
            w.push("login_time >= ?", json!(v));
        }
        if let Some(v) = &page.end_time {
            w.push("login_time <= ?", json!(format!("{v} 23:59:59")));
        }
        let total = self.query_i64(
            &format!("SELECT COUNT(*) FROM sys_logininfor WHERE {}", w.sql()),
            &w.params,
        )?;
        let sql = format!(
            "SELECT info_id AS infoId, user_name AS userName, ipaddr, login_location AS loginLocation, browser, os, status, msg, login_time AS loginTime FROM sys_logininfor WHERE {} ORDER BY info_id DESC LIMIT ? OFFSET ?",
            w.sql()
        );
        let mut params = w.params.clone();
        params.push(json!(page.limit()));
        params.push(json!(page.offset()));
        Ok((self.query_json(&sql, &params)?, total))
    }

    pub fn delete_login_infos(&self, ids: &[i64]) -> Result<(), StoreError> {
        self.delete_ids("sys_logininfor", "info_id", ids)?;
        Ok(())
    }

    pub fn clean_login_infos(&self) -> Result<u64, StoreError> {
        self.execute("DELETE FROM sys_logininfor", &[])
    }

    // ==================== 定时任务 ====================
    pub fn list_jobs(&self, page: &PageQuery) -> Result<(Vec<Value>, i64), StoreError> {
        let mut w = Where::new();
        w.push("1=1", json!(""));
        if let Some(v) = page.filter("jobName") {
            w.push("job_name LIKE ?", json!(format!("%{v}%")));
        }
        if let Some(v) = page.filter("jobGroup") {
            w.push("job_group = ?", json!(v));
        }
        if let Some(v) = page.filter("status") {
            w.push("status = ?", json!(v));
        }
        let total = self.query_i64(
            &format!("SELECT COUNT(*) FROM sys_job WHERE {}", w.sql()),
            &w.params,
        )?;
        let sql = format!(
            "SELECT job_id AS jobId, job_name AS jobName, job_group AS jobGroup, invoke_target AS invokeTarget, cron_expression AS cronExpression, misfire_policy AS misfirePolicy, concurrent, status, create_by AS createBy, create_time AS createTime, update_by AS updateBy, update_time AS updateTime, remark FROM sys_job WHERE {} ORDER BY job_id ASC LIMIT ? OFFSET ?",
            w.sql()
        );
        let mut params = w.params.clone();
        params.push(json!(page.limit()));
        params.push(json!(page.offset()));
        Ok((self.query_json(&sql, &params)?, total))
    }

    pub fn get_job(&self, job_id: i64) -> Result<Option<Value>, StoreError> {
        self.query_one("SELECT job_id AS jobId, job_name AS jobName, job_group AS jobGroup, invoke_target AS invokeTarget, cron_expression AS cronExpression, misfire_policy AS misfirePolicy, concurrent, status, create_by AS createBy, create_time AS createTime, update_by AS updateBy, update_time AS updateTime, remark FROM sys_job WHERE job_id = ?", &[json!(job_id)])
    }

    pub fn create_job(&self, data: &Value, actor: &str) -> Result<i64, StoreError> {
        self.insert(
            "sys_job",
            &[
                ("job_name", json!(s(data, "jobName"))),
                (
                    "job_group",
                    json!(if s(data, "jobGroup").is_empty() {
                        "DEFAULT".into()
                    } else {
                        s(data, "jobGroup")
                    }),
                ),
                ("invoke_target", json!(s(data, "invokeTarget"))),
                ("cron_expression", json!(s(data, "cronExpression"))),
                (
                    "misfire_policy",
                    json!(if s(data, "misfirePolicy").is_empty() {
                        "1".into()
                    } else {
                        s(data, "misfirePolicy")
                    }),
                ),
                (
                    "concurrent",
                    json!(if s(data, "concurrent").is_empty() {
                        "1".into()
                    } else {
                        s(data, "concurrent")
                    }),
                ),
                (
                    "status",
                    json!(if s(data, "status").is_empty() {
                        "1".into()
                    } else {
                        s(data, "status")
                    }),
                ),
                ("create_by", json!(actor)),
                ("create_time", json!(now_string())),
                ("remark", json!(s(data, "remark"))),
            ],
        )
    }

    pub fn update_job(&self, data: &Value, actor: &str) -> Result<(), StoreError> {
        self.update(
            "sys_job",
            "job_id",
            i(data, "jobId"),
            &[
                ("job_name", json!(s(data, "jobName"))),
                ("job_group", json!(s(data, "jobGroup"))),
                ("invoke_target", json!(s(data, "invokeTarget"))),
                ("cron_expression", json!(s(data, "cronExpression"))),
                ("misfire_policy", json!(s(data, "misfirePolicy"))),
                ("concurrent", json!(s(data, "concurrent"))),
                ("status", json!(s(data, "status"))),
                ("update_by", json!(actor)),
                ("update_time", json!(now_string())),
                ("remark", json!(s(data, "remark"))),
            ],
        )?;
        Ok(())
    }

    pub fn delete_jobs(&self, ids: &[i64]) -> Result<(), StoreError> {
        self.delete_ids("sys_job", "job_id", ids)?;
        Ok(())
    }

    pub fn change_job_status(
        &self,
        job_id: i64,
        status: &str,
        actor: &str,
    ) -> Result<(), StoreError> {
        self.update(
            "sys_job",
            "job_id",
            job_id,
            &[
                ("status", json!(status)),
                ("update_by", json!(actor)),
                ("update_time", json!(now_string())),
            ],
        )?;
        Ok(())
    }

    // ==================== 代码生成（基于 PostgreSQL information_schema 元数据） ====================
    pub fn list_gen_tables(&self, page: &PageQuery) -> Result<(Vec<Value>, i64), StoreError> {
        let mut w = Where::new();
        w.push("1=1", json!(""));
        if let Some(v) = page.filter("tableName") {
            w.push("table_name LIKE ?", json!(format!("%{v}%")));
        }
        if let Some(v) = page.filter("tableComment") {
            w.push("table_comment LIKE ?", json!(format!("%{v}%")));
        }
        let total = self.query_i64(
            &format!("SELECT COUNT(*) FROM sys_gen_table WHERE {}", w.sql()),
            &w.params,
        )?;
        let sql = format!(
            "SELECT table_id AS tableId, table_name AS tableName, table_comment AS tableComment, class_name AS className, tpl_category AS tplCategory, package_name AS packageName, module_name AS moduleName, business_name AS businessName, function_name AS functionName, function_author AS functionAuthor, create_time AS createTime, update_time AS updateTime FROM sys_gen_table WHERE {} ORDER BY table_id DESC LIMIT ? OFFSET ?",
            w.sql()
        );
        let mut params = w.params.clone();
        params.push(json!(page.limit()));
        params.push(json!(page.offset()));
        Ok((self.query_json(&sql, &params)?, total))
    }

    pub fn list_db_tables(&self, page: &PageQuery) -> Result<(Vec<Value>, i64), StoreError> {
        let mut w = Where::new();
        w.push("table_schema = 'public'", json!(""));
        w.push("table_type = 'BASE TABLE'", json!(""));
        if let Some(v) = page.filter("tableName") {
            w.push("table_name LIKE ?", json!(format!("%{v}%")));
        }
        let total = self.query_i64(
            &format!(
                "SELECT COUNT(*) FROM information_schema.tables WHERE {}",
                w.sql()
            ),
            &w.params,
        )?;
        let sql = format!(
            "SELECT table_name AS tableName, '' AS tableComment, '' AS createTime, '' AS updateTime FROM information_schema.tables WHERE {} ORDER BY table_name ASC LIMIT ? OFFSET ?",
            w.sql()
        );
        let mut params = w.params.clone();
        params.push(json!(page.limit()));
        params.push(json!(page.offset()));
        Ok((self.query_json(&sql, &params)?, total))
    }

    pub fn get_gen_table(&self, table_id: i64) -> Result<Option<Value>, StoreError> {
        self.query_one("SELECT table_id AS tableId, table_name AS tableName, table_comment AS tableComment, class_name AS className, tpl_category AS tplCategory, package_name AS packageName, module_name AS moduleName, business_name AS businessName, function_name AS functionName, function_author AS functionAuthor, create_time AS createTime, update_time AS updateTime FROM sys_gen_table WHERE table_id = ?", &[json!(table_id)])
    }

    pub fn import_tables(&self, tables: &str) -> Result<usize, StoreError> {
        let mut count = 0;
        for raw in tables.split(',') {
            let t = raw.trim();
            if t.is_empty() {
                continue;
            }
            let exists = self.query_i64(
                "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = 'public' AND table_name = ?",
                &[json!(t)],
            )?;
            if exists == 0 {
                continue;
            }
            let already = self.query_i64(
                "SELECT COUNT(*) FROM sys_gen_table WHERE table_name = ?",
                &[json!(t)],
            )?;
            if already > 0 {
                continue;
            }
            let stripped = t
                .strip_prefix("biz_")
                .or_else(|| t.strip_prefix("sys_"))
                .unwrap_or(t);
            let camel = to_camel(stripped);
            let business = stripped.replace('_', "-");
            self.insert(
                "sys_gen_table",
                &[
                    ("table_name", json!(t)),
                    ("table_comment", json!(format!("{camel} 表"))),
                    ("class_name", json!(camel)),
                    ("tpl_category", json!("crud")),
                    ("package_name", json!("com.ruoyi.business")),
                    ("module_name", json!("business")),
                    ("business_name", json!(business)),
                    ("function_name", json!(camel)),
                    ("function_author", json!("ruoyi")),
                    ("create_time", json!(now_string())),
                    ("update_time", json!(now_string())),
                ],
            )?;
            count += 1;
        }
        Ok(count)
    }

    pub fn delete_gen_tables(&self, ids: &[i64]) -> Result<(), StoreError> {
        self.delete_ids("sys_gen_table", "table_id", ids)?;
        Ok(())
    }

    /// 预览生成代码：Rust 结构体 + 若依风格路由骨架 + Vue API 片段。
    pub fn preview_gen_code(&self, table_id: i64) -> Result<Value, StoreError> {
        let Some(t) = self.get_gen_table(table_id)? else {
            return Err(StoreError::NotFound("生成表不存在".into()));
        };
        let table = t.get("tableName").and_then(|x| x.as_str()).unwrap_or("");
        let class_name = t.get("className").and_then(|x| x.as_str()).unwrap_or("Biz");
        let cols = self.query_json(
            "SELECT column_name AS name, data_type AS type FROM information_schema.columns WHERE table_schema = 'public' AND table_name = ? ORDER BY ordinal_position",
            &[json!(table)],
        )?;
        let mut fields = String::new();
        let mut rust_struct = format!("pub struct {class_name} {{\n");
        for c in &cols {
            let name = c.get("name").and_then(|x| x.as_str()).unwrap_or("");
            let ty = c.get("type").and_then(|x| x.as_str()).unwrap_or("TEXT");
            fields.push_str(&format!("  {name} {ty},\n"));
            let rust_ty = if ty.to_uppercase().contains("INT") {
                "i64"
            } else if ty.to_uppercase().contains("REAL") || ty.to_uppercase().contains("DOUBLE") {
                "f64"
            } else {
                "String"
            };
            rust_struct.push_str(&format!("    pub {}: {},\n", camel_ident(name), rust_ty));
        }
        rust_struct.push_str("}\n");
        Ok(json!({
            "tableName": table,
            "className": class_name,
            "columns": cols,
            "files": {
                "domain.rs": rust_struct,
                "api.ts": format!("import request from '@/utils/request'\n\nexport function list{class_name}(query) {{\n  return request({{ url: '/business/{table}/list', method: 'get', params: query }})\n}}\n\nexport function get{class_name}(id) {{\n  return request({{ url: '/business/{table}/' + id, method: 'get' }})\n}}\n\nexport function add{class_name}(data) {{\n  return request({{ url: '/business/{table}', method: 'post', data }})\n}}\n\nexport function update{class_name}(data) {{\n  return request({{ url: '/business/{table}', method: 'put', data }})\n}}\n\nexport function del{class_name}(id) {{\n  return request({{ url: '/business/{table}/' + id, method: 'delete' }})\n}}\n"),
                "menu.sql": format!("-- 若依菜单权限占位\n-- INSERT INTO sys_menu(menu_name, parent_id, order_num, path, component, menu_type, perms) VALUES ('{class_name}管理', 2000, 1, '{table}', 'business/{table}/index', 'C', 'business:{table}:list');")
            }
        }))
    }

    pub fn gen_code_by_table(&self, table_name: &str) -> Result<Value, StoreError> {
        let row = self.query_one(
            "SELECT table_id AS tableId FROM sys_gen_table WHERE table_name = ?",
            &[json!(table_name)],
        )?;
        match row.and_then(|r| r.get("tableId").and_then(|x| x.as_i64())) {
            Some(id) => self.preview_gen_code(id),
            None => Err(StoreError::NotFound(format!("表 {table_name} 尚未导入"))),
        }
    }
}

/// 将扁平列表按 parentId 组装为树（若依前端 treeselect 结构）。
pub fn build_tree(
    rows: Vec<Value>,
    id_key: &str,
    parent_key: &str,
    children_key: &str,
) -> Vec<Value> {
    use std::collections::HashMap;
    let mut nodes: Vec<Value> = rows
        .into_iter()
        .map(|mut r| {
            if let Some(obj) = r.as_object_mut() {
                obj.insert(children_key.to_string(), json!([]));
            }
            r
        })
        .collect();
    let mut index: HashMap<i64, usize> = HashMap::new();
    for (i, n) in nodes.iter().enumerate() {
        if let Some(id) = n.get(id_key).and_then(|x| x.as_i64()) {
            index.insert(id, i);
        }
    }
    let mut roots: Vec<Value> = Vec::new();
    let mut child_map: HashMap<i64, Vec<Value>> = HashMap::new();
    for n in nodes.drain(..) {
        let parent_id = n.get(parent_key).and_then(|x| x.as_i64()).unwrap_or(0);
        if parent_id != 0 && index.contains_key(&parent_id) {
            child_map.entry(parent_id).or_default().push(n);
        } else {
            roots.push(n);
        }
    }
    fn attach(
        mut node: Value,
        child_map: &mut HashMap<i64, Vec<Value>>,
        id_key: &str,
        children_key: &str,
    ) -> Value {
        let id = node.get(id_key).and_then(|x| x.as_i64()).unwrap_or(0);
        if let Some(children) = child_map.remove(&id) {
            let attached: Vec<Value> = children
                .into_iter()
                .map(|c| attach(c, child_map, id_key, children_key))
                .collect();
            if let Some(obj) = node.as_object_mut() {
                obj.insert(children_key.to_string(), Value::Array(attached));
            }
        }
        node
    }
    roots
        .into_iter()
        .map(|r| attach(r, &mut child_map, id_key, children_key))
        .collect()
}

fn to_camel(s: &str) -> String {
    let mut out = String::new();
    let mut upper = true;
    for ch in s.chars() {
        if ch == '_' {
            upper = true;
        } else if upper {
            out.extend(ch.to_uppercase());
            upper = false;
        } else {
            out.push(ch);
        }
    }
    out
}

fn camel_ident(s: &str) -> String {
    let mut out = String::new();
    let mut upper = false;
    for ch in s.chars() {
        if ch == '_' {
            upper = true;
        } else if upper {
            out.extend(ch.to_uppercase());
            upper = false;
        } else {
            out.push(ch);
        }
    }
    out
}

/// 将若依 `1,2,3` 形式的路径参数转成 id 列表（供 handler 复用）。
pub fn ids_from_path(raw: &str) -> Vec<i64> {
    parse_ids(raw)
}
