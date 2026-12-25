//! ruoyi-store — PostgreSQL 持久化层：若依系统表 + ruoyi 业务表，幂等迁移与种子数据。
//!
//! 使用外部 PostgreSQL（`DATABASE_URL` / `RUOYI_PG_DSN`），适配 GitHub Actions 等无状态
//! 运行环境跨接棒持久化；内部通过专用数据库工作线程隔离同步驱动与 tokio 运行时。

pub mod business;
pub mod db;
pub mod schema;
pub mod seed;
pub mod system;

pub use db::{Db, StoreError};
