//! 宿主环境体检（对齐 `hosttools`）：108 项工具/协议库统一目录 + PATH/路径/Python 模块探测，
//! 并驱动「宿主环境」页面与 Agent 提示（`cached_summary_text` 注入可用工具与用途）。
//!
//! 同一份 catalog 同时给出缺失时的安装提示；环境检测结果缓存 30 秒，`refresh=1` 强制刷新。

use crate::state::AppState;
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

pub const CATEGORY_ORDER: &[(&str, &str)] = &[
    ("network", "网络与主机"),
    ("dns", "子域名与 DNS"),
    ("osint", "OSINT 画像"),
    ("web", "Web 应用"),
    ("cred", "凭据与口令"),
    ("code", "代码与密钥"),
    ("exploit", "漏洞利用"),
    ("mobile", "移动端逆向"),
    ("middleware", "中间件协议"),
    ("pivot", "内网与隧道"),
    ("oob", "外带与回连"),
    ("material", "资料与字典"),
    ("runtime", "通用与运行时"),
];

#[derive(Debug, Clone)]
pub struct ToolDef {
    pub name: &'static str,
    pub bin: &'static str,
    pub category: &'static str,
    pub kind: &'static str,
    pub apt: &'static str,
    pub pip: &'static str,
    pub detect: &'static str,
    pub repo: &'static str,
    pub purpose: &'static str,
}

pub const CATALOG: &[ToolDef] = &[
    ToolDef {
        name: "nmap",
        bin: "",
        category: "network",
        kind: "apt",
        apt: "nmap",
        pip: "",
        detect: "",
        repo: "",
        purpose: "端口扫描/服务指纹",
    },
    ToolDef {
        name: "masscan",
        bin: "",
        category: "network",
        kind: "apt",
        apt: "masscan",
        pip: "",
        detect: "",
        repo: "",
        purpose: "大规模端口快扫",
    },
    ToolDef {
        name: "sqlmap",
        bin: "",
        category: "web",
        kind: "apt",
        apt: "sqlmap",
        pip: "",
        detect: "",
        repo: "",
        purpose: "SQL 注入检测与利用",
    },
    ToolDef {
        name: "imagemagick",
        bin: "magick",
        category: "runtime",
        kind: "apt",
        apt: "imagemagick",
        pip: "",
        detect: "any:path:/usr/bin/magick",
        repo: "",
        purpose: "证据图片处理：拼图/水印/脱敏（报告照片证据必需）",
    },
    ToolDef {
        name: "libreoffice",
        bin: "",
        category: "runtime",
        kind: "apt",
        apt: "libreoffice-writer libreoffice-calc libreoffice-impress",
        pip: "",
        detect: "",
        repo: "",
        purpose: "文档证据预览：Word/Excel/PPT→PDF（附件缩略图与报告预览）",
    },
    ToolDef {
        name: "poppler",
        bin: "pdftoppm",
        category: "runtime",
        kind: "apt",
        apt: "poppler-utils",
        pip: "",
        detect: "",
        repo: "",
        purpose: "PDF 转图片（文档证据预览必需）",
    },
    ToolDef {
        name: "ffuf",
        bin: "",
        category: "web",
        kind: "apt",
        apt: "ffuf",
        pip: "",
        detect: "",
        repo: "",
        purpose: "目录/参数模糊枚举",
    },
    ToolDef {
        name: "gobuster",
        bin: "",
        category: "web",
        kind: "apt",
        apt: "gobuster",
        pip: "",
        detect: "",
        repo: "",
        purpose: "目录/DNS/vhost 爆破",
    },
    ToolDef {
        name: "nikto",
        bin: "",
        category: "web",
        kind: "script",
        apt: "",
        pip: "",
        detect: "",
        repo: "",
        purpose: "Web 服务器常见问题扫描",
    },
    ToolDef {
        name: "whatweb",
        bin: "",
        category: "web",
        kind: "apt",
        apt: "whatweb",
        pip: "",
        detect: "",
        repo: "",
        purpose: "Web 指纹识别",
    },
    ToolDef {
        name: "hydra",
        bin: "",
        category: "cred",
        kind: "apt",
        apt: "hydra",
        pip: "",
        detect: "",
        repo: "",
        purpose: "在线口令爆破(ssh/登录表单等)",
    },
    ToolDef {
        name: "john",
        bin: "",
        category: "cred",
        kind: "apt",
        apt: "john",
        pip: "",
        detect: "",
        repo: "",
        purpose: "离线口令破解",
    },
    ToolDef {
        name: "hashcat",
        bin: "",
        category: "cred",
        kind: "apt",
        apt: "hashcat",
        pip: "",
        detect: "",
        repo: "",
        purpose: "GPU 口令破解",
    },
    ToolDef {
        name: "curl",
        bin: "",
        category: "runtime",
        kind: "apt",
        apt: "curl",
        pip: "",
        detect: "",
        repo: "",
        purpose: "HTTP 请求与调试",
    },
    ToolDef {
        name: "openssl",
        bin: "",
        category: "network",
        kind: "apt",
        apt: "openssl",
        pip: "",
        detect: "",
        repo: "",
        purpose: "TLS 证书检查/加解密",
    },
    ToolDef {
        name: "python3",
        bin: "",
        category: "runtime",
        kind: "apt",
        apt: "python3",
        pip: "",
        detect: "",
        repo: "",
        purpose: "脚本执行/自定义 PoC",
    },
    ToolDef {
        name: "nc",
        bin: "",
        category: "network",
        kind: "apt",
        apt: "netcat-openbsd",
        pip: "",
        detect: "",
        repo: "",
        purpose: "TCP/UDP 连接与监听(反连交互)",
    },
    ToolDef {
        name: "dig",
        bin: "",
        category: "dns",
        kind: "apt",
        apt: "dnsutils",
        pip: "",
        detect: "",
        repo: "",
        purpose: "DNS 查询",
    },
    ToolDef {
        name: "ssh",
        bin: "",
        category: "network",
        kind: "apt",
        apt: "openssh-client",
        pip: "",
        detect: "",
        repo: "",
        purpose: "登录验证/隧道",
    },
    ToolDef {
        name: "testssl.sh",
        bin: "testssl",
        category: "network",
        kind: "apt",
        apt: "testssl.sh",
        pip: "",
        detect: "",
        repo: "",
        purpose: "TLS 配置弱项扫描",
    },
    ToolDef {
        name: "nodejs",
        bin: "node",
        category: "runtime",
        kind: "apt",
        apt: "nodejs",
        pip: "",
        detect: "",
        repo: "",
        purpose: "Node 运行时(npx 随装",
    },
    ToolDef {
        name: "nuclei",
        bin: "",
        category: "web",
        kind: "github",
        apt: "",
        pip: "",
        detect: "",
        repo: "projectdiscovery/nuclei",
        purpose: "基于模板的漏洞扫描(漏洞情报联动)",
    },
    ToolDef {
        name: "httpx",
        bin: "",
        category: "web",
        kind: "github",
        apt: "",
        pip: "",
        detect: "",
        repo: "projectdiscovery/httpx",
        purpose: "Web 存活/指纹批量探测(projectdiscovery 版)",
    },
    ToolDef {
        name: "subfinder",
        bin: "",
        category: "dns",
        kind: "github",
        apt: "",
        pip: "",
        detect: "",
        repo: "projectdiscovery/subfinder",
        purpose: "子域名枚举",
    },
    ToolDef {
        name: "naabu",
        bin: "",
        category: "network",
        kind: "github",
        apt: "",
        pip: "",
        detect: "",
        repo: "projectdiscovery/naabu",
        purpose: "快速端口扫描(与 httpx 联动筛存活)",
    },
    ToolDef {
        name: "dnsx",
        bin: "",
        category: "dns",
        kind: "github",
        apt: "",
        pip: "",
        detect: "",
        repo: "projectdiscovery/dnsx",
        purpose: "DNS 解析/爆破/记录提取",
    },
    ToolDef {
        name: "katana",
        bin: "",
        category: "web",
        kind: "github",
        apt: "",
        pip: "",
        detect: "",
        repo: "projectdiscovery/katana",
        purpose: "Web 爬虫(爬深层路径与参数)",
    },
    ToolDef {
        name: "tlsx",
        bin: "",
        category: "network",
        kind: "github",
        apt: "",
        pip: "",
        detect: "",
        repo: "projectdiscovery/tlsx",
        purpose: "TLS 证书信息提取(证书/ SAN / 过期)",
    },
    ToolDef {
        name: "java",
        bin: "",
        category: "mobile",
        kind: "apt",
        apt: "openjdk-17-jre-headless",
        pip: "",
        detect: "",
        repo: "",
        purpose: "JVM 运行时（apktool/jadx 依赖）",
    },
    ToolDef {
        name: "apktool",
        bin: "",
        category: "mobile",
        kind: "apt",
        apt: "apktool",
        pip: "",
        detect: "",
        repo: "",
        purpose: "APK 解包/重打包（资源 + smali）",
    },
    ToolDef {
        name: "aapt",
        bin: "",
        category: "mobile",
        kind: "apt",
        apt: "aapt",
        pip: "",
        detect: "",
        repo: "",
        purpose: "APK manifest/资源清单解析",
    },
    ToolDef {
        name: "adb",
        bin: "",
        category: "mobile",
        kind: "apt",
        apt: "adb",
        pip: "",
        detect: "",
        repo: "",
        purpose: "Android 设备直连：安装/拉取/日志/端口转发",
    },
    ToolDef {
        name: "jadx",
        bin: "",
        category: "mobile",
        kind: "script",
        apt: "",
        pip: "",
        detect: "",
        repo: "",
        purpose: "APK→Java 反编译（接口/密钥/业务逻辑）",
    },
    ToolDef {
        name: "killwxapkg",
        bin: "killwxapkg",
        category: "mobile",
        kind: "script",
        apt: "",
        pip: "",
        detect: "",
        repo: "",
        purpose: "微信小程序解包（自动解密/分包/还原工程）",
    },
    ToolDef {
        name: "wedecode",
        bin: "wedecode",
        category: "mobile",
        kind: "script",
        apt: "",
        pip: "",
        detect: "",
        repo: "",
        purpose: "小程序高质量解包（WXML/WXS/WASM/4.x；GPL-3.0 外部工具）",
    },
    ToolDef {
        name: "frida",
        bin: "frida",
        category: "mobile",
        kind: "pip",
        apt: "",
        pip: "frida-tools",
        detect: "",
        repo: "",
        purpose: "动态 Hook（SSL pinning/加密/风控绕过）",
    },
    ToolDef {
        name: "objection",
        bin: "",
        category: "mobile",
        kind: "pip",
        apt: "",
        pip: "objection",
        detect: "",
        repo: "",
        purpose: "Frida 封装：一键绕过 pinning/root 检测",
    },
    ToolDef {
        name: "wafw00f",
        bin: "",
        category: "web",
        kind: "pip",
        apt: "",
        pip: "wafw00f",
        detect: "",
        repo: "",
        purpose: "WAF 识别",
    },
    ToolDef {
        name: "impacket",
        bin: "impacket-smbexec",
        category: "cred",
        kind: "script",
        apt: "",
        pip: "",
        detect: "",
        repo: "",
        purpose: "SMB/NTLM 协议工具集(smbexec/wmiexec/secretsdump 等)",
    },
    ToolDef {
        name: "certipy",
        bin: "certipy",
        category: "cred",
        kind: "pip",
        apt: "",
        pip: "certipy-ad",
        detect: "",
        repo: "",
        purpose: "AD CS 枚举与利用(ESC1-ESC17、证书申请/中继)",
    },
    ToolDef {
        name: "bloodhound-python",
        bin: "",
        category: "cred",
        kind: "pip",
        apt: "",
        pip: "bloodhound",
        detect: "",
        repo: "",
        purpose: "BloodHound 数据采集(ACL/委派/会话路径)",
    },
    ToolDef {
        name: "ldapdomaindump",
        bin: "",
        category: "cred",
        kind: "pip",
        apt: "",
        pip: "ldapdomaindump",
        detect: "",
        repo: "",
        purpose: "LDAP 域信息批量导出(用户/组/策略)",
    },
    ToolDef {
        name: "adidnsdump",
        bin: "",
        category: "cred",
        kind: "pip",
        apt: "",
        pip: "adidnsdump",
        detect: "",
        repo: "",
        purpose: "ADIDNS 记录枚举(内网主机名发现)",
    },
    ToolDef {
        name: "kerbrute",
        bin: "",
        category: "cred",
        kind: "github",
        apt: "",
        pip: "",
        detect: "",
        repo: "ropnop/kerbrute",
        purpose: "Kerberos 用户名枚举/喷洒(控锁定风险)",
    },
    ToolDef {
        name: "winpeas",
        bin: "",
        category: "cred",
        kind: "script",
        apt: "",
        pip: "",
        detect: "path:/opt/winpeas/winPEASx64.exe",
        repo: "",
        purpose: "Windows 提权枚举(PEASS 系列)",
    },
    ToolDef {
        name: "seclists",
        bin: "",
        category: "material",
        kind: "script",
        apt: "",
        pip: "",
        detect: "dir:/opt/SecLists",
        repo: "",
        purpose: "通用字典集(目录/参数/用户名爆破语料)",
    },
    ToolDef {
        name: "gitleaks",
        bin: "",
        category: "code",
        kind: "github",
        apt: "",
        pip: "",
        detect: "",
        repo: "gitleaks/gitleaks",
        purpose: "代码/配置里的密钥扫描(检测硬编码凭据)",
    },
    ToolDef {
        name: "arjun",
        bin: "",
        category: "web",
        kind: "pip",
        apt: "",
        pip: "arjun",
        detect: "",
        repo: "",
        purpose: "HTTP 参数发现(隐藏参数枚举)",
    },
    ToolDef {
        name: "jwt_tool",
        bin: "",
        category: "web",
        kind: "script",
        apt: "",
        pip: "",
        detect: "",
        repo: "",
        purpose: "JWT 测试(alg 混淆/kid 注入/密钥爆破)",
    },
    ToolDef {
        name: "ysoserial",
        bin: "",
        category: "exploit",
        kind: "github",
        apt: "",
        pip: "",
        detect: "path:/opt/ysoserial.jar",
        repo: "frohoff/ysoserial",
        purpose: "Java 反序列化 payload 生成(需按目标 classpath 选链)",
    },
    ToolDef {
        name: "ysoserial.net",
        bin: "",
        category: "exploit",
        kind: "script",
        apt: "",
        pip: "",
        detect: "dir:/opt/ysoserial.net",
        repo: "",
        purpose: ".NET 反序列化/ViewState payload 生成(Windows 侧运行)",
    },
    ToolDef {
        name: "searchsploit",
        bin: "",
        category: "exploit",
        kind: "script",
        apt: "",
        pip: "",
        detect: "",
        repo: "",
        purpose: "ExploitDB 本地检索(组件/CVE 对应 PoC)",
    },
    ToolDef {
        name: "trivy",
        bin: "",
        category: "code",
        kind: "github",
        apt: "",
        pip: "",
        detect: "",
        repo: "aquasecurity/trivy",
        purpose: "镜像/依赖/IaC 漏洞与密钥扫描",
    },
    ToolDef {
        name: "kubectl",
        bin: "",
        category: "network",
        kind: "script",
        apt: "",
        pip: "",
        detect: "",
        repo: "",
        purpose: "K8s 集群操作与 RBAC 探测",
    },
    ToolDef {
        name: "kube-hunter",
        bin: "",
        category: "network",
        kind: "pip",
        apt: "",
        pip: "kube-hunter",
        detect: "",
        repo: "",
        purpose: "K8s 攻击面探测(远程/集群内)",
    },
    ToolDef {
        name: "awscli",
        bin: "aws",
        category: "network",
        kind: "apt",
        apt: "awscli",
        pip: "",
        detect: "",
        repo: "",
        purpose: "AWS 凭据验证与资源枚举(只读)",
    },
    ToolDef {
        name: "gau",
        bin: "",
        category: "dns",
        kind: "github",
        apt: "",
        pip: "",
        detect: "",
        repo: "lc/gau",
        purpose: "被动 URL 收集(wayback/commoncrawl/otx)",
    },
    ToolDef {
        name: "waybackurls",
        bin: "",
        category: "dns",
        kind: "github",
        apt: "",
        pip: "",
        detect: "",
        repo: "tomnomnom/waybackurls",
        purpose: "Wayback 历史 URL 提取",
    },
    ToolDef {
        name: "chisel",
        bin: "",
        category: "pivot",
        kind: "github",
        apt: "",
        pip: "",
        detect: "",
        repo: "jpillora/chisel",
        purpose: "内网穿透与隧道(TCP/UDP/SOCKS 隧道)",
    },
    ToolDef {
        name: "amass",
        bin: "",
        category: "dns",
        kind: "github",
        apt: "",
        pip: "",
        detect: "",
        repo: "OWASP/Amass",
        purpose: "子域名枚举(OWASP",
    },
    ToolDef {
        name: "dalfox",
        bin: "",
        category: "web",
        kind: "github",
        apt: "",
        pip: "",
        detect: "",
        repo: "hahwul/dalfox",
        purpose: "XSS 扫描与利用(反射型/存储型/DOM)",
    },
    ToolDef {
        name: "feroxbuster",
        bin: "",
        category: "web",
        kind: "github",
        apt: "",
        pip: "",
        detect: "",
        repo: "epi052/feroxbuster",
        purpose: "目录/文件爆破(Rust 版",
    },
    ToolDef {
        name: "socat",
        bin: "",
        category: "pivot",
        kind: "apt",
        apt: "socat",
        pip: "",
        detect: "",
        repo: "",
        purpose: "多用途网络中继(反弹 shell 稳定化/端口转发)",
    },
    ToolDef {
        name: "proxychains4",
        bin: "proxychains4",
        category: "pivot",
        kind: "apt",
        apt: "proxychains4",
        pip: "",
        detect: "",
        repo: "",
        purpose: "任意 TCP 工具走 SOCKS 代理(隧道出口)",
    },
    ToolDef {
        name: "evil-winrm",
        bin: "",
        category: "pivot",
        kind: "script",
        apt: "",
        pip: "",
        detect: "",
        repo: "",
        purpose: "WinRM 落地 shell(Windows 横向落地)",
    },
    ToolDef {
        name: "ligolo-ng",
        bin: "",
        category: "pivot",
        kind: "github",
        apt: "",
        pip: "",
        detect: "",
        repo: "nicocha30/ligolo-ng",
        purpose: "TUN 反向代理(内网直达/双 bind)",
    },
    ToolDef {
        name: "responder",
        bin: "",
        category: "cred",
        kind: "script",
        apt: "",
        pip: "",
        detect: "",
        repo: "",
        purpose: "LLMNR/NBT-NS 毒化(内网凭据捕获)",
    },
    ToolDef {
        name: "tcpdump",
        bin: "",
        category: "network",
        kind: "apt",
        apt: "tcpdump",
        pip: "",
        detect: "",
        repo: "",
        purpose: "网络抓包(流量取证)",
    },
    ToolDef {
        name: "pspy",
        bin: "pspy64",
        category: "exploit",
        kind: "github",
        apt: "",
        pip: "",
        detect: "",
        repo: "DominicBreuker/pspy",
        purpose: "无特权进程监视(发现权限保持点)",
    },
    ToolDef {
        name: "linpeas",
        bin: "linpeas",
        category: "exploit",
        kind: "github",
        apt: "",
        pip: "",
        detect: "",
        repo: "peass-ng/PEASS-ng",
        purpose: "Linux 提权枚举(PEASS 系列)",
    },
    ToolDef {
        name: "sshuttle",
        bin: "",
        category: "pivot",
        kind: "apt",
        apt: "sshuttle",
        pip: "",
        detect: "",
        repo: "",
        purpose: "SSH 隧道直连远端网段(路由级 pivot)",
    },
    ToolDef {
        name: "sliver-client",
        bin: "",
        category: "pivot",
        kind: "github",
        apt: "",
        pip: "",
        detect: "",
        repo: "BishopFox/sliver",
        purpose: "Sliver C2 客户端(控制台/生成植入体/导入自定义 c2profile)",
    },
    ToolDef {
        name: "sliver-server",
        bin: "",
        category: "pivot",
        kind: "github",
        apt: "",
        pip: "",
        detect: "",
        repo: "BishopFox/sliver",
        purpose: "Sliver C2 服务端(监听器/会话；配合自定义 c2profile)",
    },
    ToolDef {
        name: "notify",
        bin: "",
        category: "oob",
        kind: "github",
        apt: "",
        pip: "",
        detect: "",
        repo: "projectdiscovery/notify",
        purpose: "外带数据接收(DNS/HTTP/TLS 多通道)",
    },
    ToolDef {
        name: "interactsh-client",
        bin: "interactsh-client",
        category: "oob",
        kind: "github",
        apt: "",
        pip: "",
        detect: "",
        repo: "projectdiscovery/interactsh",
        purpose: "OOB 回连客户端(配合 nuclei 的 oob 模板)",
    },
    ToolDef {
        name: "netexec",
        bin: "netexec",
        category: "cred",
        kind: "script",
        apt: "",
        pip: "",
        detect: "",
        repo: "",
        purpose: "SMB/WinRM 横移与凭据喷洒(现代版 CrackMapExec；PyPI 已撤包，需源码安装)",
    },
    ToolDef {
        name: "chromium",
        bin: "chromium",
        category: "web",
        kind: "apt",
        apt: "chromium",
        pip: "",
        detect: "",
        repo: "",
        purpose: "无头浏览器渲染/截图(浏览器自动化与 SPA 接口提取)",
    },
    ToolDef {
        name: "semgrep",
        bin: "",
        category: "code",
        kind: "pip",
        apt: "",
        pip: "semgrep",
        detect: "",
        repo: "",
        purpose: "源码静态规则扫描(SAST)",
    },
    ToolDef {
        name: "pwntools",
        bin: "pwn",
        category: "exploit",
        kind: "pip",
        apt: "",
        pip: "pwntools",
        detect: "",
        repo: "",
        purpose: "漏洞利用脚本框架(写 exploit 用)",
    },
    ToolDef {
        name: "gmqtt",
        bin: "",
        category: "middleware",
        kind: "pip",
        apt: "",
        pip: "gmqtt",
        detect: "python:gmqtt",
        repo: "",
        purpose: "MQTT 协议客户端(枚举/订阅/发布 broker)",
    },
    ToolDef {
        name: "paho-mqtt",
        bin: "",
        category: "middleware",
        kind: "pip",
        apt: "",
        pip: "paho-mqtt",
        detect: "python:paho",
        repo: "",
        purpose: "MQTT 协议客户端(脚本用",
    },
    ToolDef {
        name: "pika",
        bin: "",
        category: "middleware",
        kind: "pip",
        apt: "",
        pip: "pika",
        detect: "python:pika",
        repo: "",
        purpose: "RabbitMQ AMQP 协议客户端(读队列/投递)",
    },
    ToolDef {
        name: "amqpstorm",
        bin: "",
        category: "middleware",
        kind: "pip",
        apt: "",
        pip: "amqpstorm",
        detect: "python:amqpstorm",
        repo: "",
        purpose: "RabbitMQ 管理 API + AMQP 客户端",
    },
    ToolDef {
        name: "confluent-kafka",
        bin: "",
        category: "middleware",
        kind: "pip",
        apt: "",
        pip: "confluent-kafka",
        detect: "python:confluent_kafka",
        repo: "",
        purpose: "Kafka 协议客户端(读 topic/消费组)",
    },
    ToolDef {
        name: "kombu",
        bin: "",
        category: "middleware",
        kind: "pip",
        apt: "",
        pip: "kombu",
        detect: "python:kombu",
        repo: "",
        purpose: "多协议消息队列客户端(AMQP/Redis/SQS 等)",
    },
    ToolDef {
        name: "pymongo",
        bin: "",
        category: "middleware",
        kind: "pip",
        apt: "",
        pip: "pymongo",
        detect: "python:pymongo",
        repo: "",
        purpose: "MongoDB 协议客户端(枚举库/读集合)",
    },
    ToolDef {
        name: "pymysql",
        bin: "",
        category: "middleware",
        kind: "pip",
        apt: "",
        pip: "pymysql",
        detect: "python:pymysql",
        repo: "",
        purpose: "MySQL 协议客户端(枚举库/读表)",
    },
    ToolDef {
        name: "psycopg2-binary",
        bin: "",
        category: "middleware",
        kind: "pip",
        apt: "",
        pip: "psycopg2-binary",
        detect: "python:psycopg2",
        repo: "",
        purpose: "PostgreSQL 协议客户端(枚举库/读表)",
    },
    ToolDef {
        name: "redis-py",
        bin: "redis",
        category: "middleware",
        kind: "pip",
        apt: "",
        pip: "redis",
        detect: "python:redis",
        repo: "",
        purpose: "Redis 协议客户端(枚举键/读配置)",
    },
    ToolDef {
        name: "zeep",
        bin: "",
        category: "middleware",
        kind: "pip",
        apt: "",
        pip: "zeep",
        detect: "python:zeep",
        repo: "",
        purpose: "SOAP 客户端(枚举 WSDL/调用接口",
    },
    ToolDef {
        name: "python-gitlab",
        bin: "",
        category: "middleware",
        kind: "pip",
        apt: "",
        pip: "python-gitlab",
        detect: "python:gitlab",
        repo: "",
        purpose: "GitLab API 客户端(枚举项目/用户/流水线)",
    },
    ToolDef {
        name: "netmiko",
        bin: "",
        category: "middleware",
        kind: "pip",
        apt: "",
        pip: "netmiko",
        detect: "python:netmiko",
        repo: "",
        purpose: "网络设备 CLI 交互(多厂商 SSH)",
    },
    ToolDef {
        name: "napalm",
        bin: "",
        category: "middleware",
        kind: "pip",
        apt: "",
        pip: "napalm",
        detect: "python:napalm",
        repo: "",
        purpose: "多厂商网络设备自动化(取配置/路由表)",
    },
    ToolDef {
        name: "splunk-sdk",
        bin: "",
        category: "middleware",
        kind: "pip",
        apt: "",
        pip: "splunk-sdk",
        detect: "python:splunklib",
        repo: "",
        purpose: "Splunk API 客户端(检索/枚举)",
    },
    ToolDef {
        name: "msfconsole",
        bin: "",
        category: "exploit",
        kind: "script",
        apt: "",
        pip: "",
        detect: "",
        repo: "",
        purpose: "Metasploit 框架(exploit/encoder)",
    },
    ToolDef {
        name: "whatwaf",
        bin: "whatwaf",
        category: "web",
        kind: "script",
        apt: "",
        pip: "",
        detect: "",
        repo: "Ekultek/WhatWaf",
        purpose: "WAF 检测与绕过建议(识别厂商并生成混淆载荷)",
    },
    ToolDef {
        name: "curl-impersonate",
        bin: "curl_chrome116",
        category: "web",
        kind: "github",
        apt: "",
        pip: "",
        detect: "",
        repo: "lwthiker/curl-impersonate",
        purpose: "浏览器 TLS/JA3 指纹伪装(绕过 TLS 指纹类 WAF/风控)",
    },
    ToolDef {
        name: "smuggler",
        bin: "smuggler",
        category: "web",
        kind: "script",
        apt: "",
        pip: "",
        detect: "",
        repo: "defparam/smuggler",
        purpose: "HTTP 请求走私检测(CL.TE/TE.CL/TE.TE)",
    },
    ToolDef {
        name: "h2csmuggler",
        bin: "",
        category: "web",
        kind: "script",
        apt: "",
        pip: "",
        detect: "",
        repo: "BishopFox/h2csmuggler",
        purpose: "HTTP/2 明文走私(绕过前端访问控制)",
    },
    ToolDef {
        name: "graphql-cop",
        bin: "graphql-cop",
        category: "web",
        kind: "script",
        apt: "",
        pip: "",
        detect: "",
        repo: "dolevf/graphql-cop",
        purpose: "GraphQL 安全审计(内省/别名爆破/注入)",
    },
    ToolDef {
        name: "kiterunner",
        bin: "kr",
        category: "web",
        kind: "github",
        apt: "",
        pip: "",
        detect: "",
        repo: "assetnote/kiterunner",
        purpose: "API 路由爆破(非标准路径/隐藏接口发现)",
    },
    ToolDef {
        name: "mitmproxy",
        bin: "mitmdump",
        category: "web",
        kind: "pip",
        apt: "",
        pip: "mitmproxy",
        detect: "python:mitmproxy",
        repo: "",
        purpose: "中间人代理(抓包/改包/WAF 绕过流量分析)",
    },
    ToolDef {
        name: "assetfinder",
        bin: "",
        category: "network",
        kind: "github",
        apt: "",
        pip: "",
        detect: "",
        repo: "tomnomnom/assetfinder",
        purpose: "多源子域名/关联资产发现(源站 IP 线索)",
    },
    ToolDef {
        name: "sherlock",
        bin: "",
        category: "osint",
        kind: "pip",
        apt: "",
        pip: "sherlock-project",
        detect: "python:sherlock_project",
        repo: "",
        purpose: "跨社交网络用户名检索(514 站点，平台已原生移植 sherlock_search)",
    },
    ToolDef {
        name: "holehe",
        bin: "",
        category: "osint",
        kind: "pip",
        apt: "",
        pip: "holehe",
        detect: "python:holehe",
        repo: "",
        purpose: "按邮箱检测注册过的网站/服务(OSINT 画像补充)",
    },
    ToolDef {
        name: "maigret",
        bin: "",
        category: "osint",
        kind: "pip",
        apt: "",
        pip: "maigret",
        detect: "python:maigret",
        repo: "",
        purpose: "用户名跨平台检索并提取主页资料(画像补充)",
    },
    ToolDef {
        name: "socialscan",
        bin: "",
        category: "osint",
        kind: "pip",
        apt: "",
        pip: "socialscan",
        detect: "python:socialscan",
        repo: "",
        purpose: "邮箱/用户名在社交平台可用性批量检测",
    },
    ToolDef {
        name: "phoneinfoga",
        bin: "",
        category: "osint",
        kind: "github",
        apt: "",
        pip: "",
        detect: "",
        repo: "sundowndev/phoneinfoga",
        purpose: "手机号 OSINT(号段归属/公开来源检索)",
    },
];

/// 缺失时的安装提示（人类可读；页面「安装方式 / 提示」列）。
pub fn install_hint(t: &ToolDef) -> String {
    match t.kind {
        "apt" => {
            if t.apt.is_empty() {
                format!("apt install {}", t.name)
            } else {
                format!("apt install {}", t.apt)
            }
        }
        "github" => format!(
            "GitHub Release: https://github.com/{}/releases",
            if t.repo.is_empty() { t.name } else { t.repo }
        ),
        "pip" => {
            if t.pip.is_empty() {
                format!("pip install {}", t.name)
            } else {
                format!("pip install {}", t.pip)
            }
        }
        "script" => {
            "一键脚本安装（git clone / 下载解压 / gem 等；需宿主助手或按官方文档）".to_string()
        }
        _ => "手工安装（官方文档）".to_string(),
    }
}

/// 缺失时可自动执行的命令（apt/pip）；github/script 走宿主助手，不直接执行。
pub fn auto_install_cmd(t: &ToolDef) -> Option<String> {
    match t.kind {
        "apt" => Some(format!(
            "apt-get install -y {}",
            if t.apt.is_empty() { t.name } else { t.apt }
        )),
        "pip" => Some(format!(
            "python3 -m pip install {}",
            if t.pip.is_empty() { t.name } else { t.pip }
        )),
        _ => None,
    }
}

pub fn find_tool(name_or_bin: &str) -> Option<&'static ToolDef> {
    let q = name_or_bin.trim().to_lowercase();
    CATALOG.iter().find(|t| {
        t.name.eq_ignore_ascii_case(&q) || (!t.bin.is_empty() && t.bin.eq_ignore_ascii_case(&q))
    })
}

// ==================== 探测 ====================

fn path_exts() -> Vec<String> {
    if cfg!(windows) {
        std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".EXE;.BAT;.CMD;.COM".into())
            .split(';')
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().to_lowercase())
            .collect()
    } else {
        vec![]
    }
}

/// 在 PATH 与受管工具目录中查找可执行文件（跨平台；Windows 尝试 PATHEXT 与 .exe/.cmd/.bat）。
pub fn which_bin(name: &str) -> Option<PathBuf> {
    let n = name.trim();
    if n.is_empty() {
        return None;
    }
    if n.contains('/') || n.contains('\\') {
        let p = PathBuf::from(n);
        return if p.is_file() { Some(p) } else { None };
    }
    let exts = path_exts();
    let find_in = |dir: &std::path::Path| -> Option<PathBuf> {
        let direct = dir.join(n);
        if direct.is_file() {
            return Some(direct);
        }
        if cfg!(windows) {
            for ext in &exts {
                let cand = dir.join(format!("{n}{ext}"));
                if cand.is_file() {
                    return Some(cand);
                }
            }
            let cand = dir.join(format!("{n}.exe"));
            if cand.is_file() {
                return Some(cand);
            }
        }
        None
    };
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            if let Some(p) = find_in(&dir) {
                return Some(p);
            }
        }
    }
    // 受管工具目录：CLI 预装 / 一键安装在 Windows 上会装到这里
    for dir in managed_bin_dirs() {
        if let Some(p) = find_in(&dir) {
            return Some(p);
        }
    }
    None
}

fn managed_bin_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(raw) = std::env::var("RUOYI_TOOLS_DIR") {
        for part in raw.split([':', ';']) {
            let p = part.trim();
            if !p.is_empty() {
                dirs.push(PathBuf::from(p));
            }
        }
    }
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        dirs.push(PathBuf::from(home).join(".ruoyi").join("tools").join("bin"));
    }
    dirs
}

static PY_PROBE_CACHE: once_cell::sync::Lazy<Mutex<HashMap<String, (bool, Instant)>>> =
    once_cell::sync::Lazy::new(|| Mutex::new(HashMap::new()));

/// 清空 Python 模块探测缓存（工具安装完成后立即刷新可用性）。
pub fn clear_probe_cache() {
    PY_PROBE_CACHE.lock().clear();
}

/// Python 模块可用性探测（带 60 秒缓存，避免 92 项体检反复 fork）。
pub fn python_module_available(module: &str) -> bool {
    {
        let c = PY_PROBE_CACHE.lock();
        if let Some((ok, exp)) = c.get(module) {
            if Instant::now() < *exp {
                return *ok;
            }
        }
    }
    let ok = if let Some(py) = which_bin("python3").or_else(|| which_bin("python")) {
        let code = format!(
            "import importlib.util,sys;sys.exit(0 if importlib.util.find_spec(\"{module}\") else 1)"
        );
        std::process::Command::new(py)
            .arg("-c")
            .arg(code)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    } else {
        false
    };
    PY_PROBE_CACHE.lock().insert(
        module.to_string(),
        (ok, Instant::now() + Duration::from_secs(60)),
    );
    ok
}

fn detect_one(expr: &str) -> bool {
    let Some((kind, target)) = expr.split_once(':') else {
        return false;
    };
    match kind.trim() {
        "path" => PathBuf::from(target.trim()).exists(),
        "dir" => PathBuf::from(target.trim()).is_dir(),
        "python" => python_module_available(target.trim()),
        _ => false,
    }
}

pub fn tool_available(t: &ToolDef) -> bool {
    if !t.detect.is_empty() {
        if let Some(rest) = t.detect.strip_prefix("any:") {
            return rest
                .split(',')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .any(detect_one);
        }
        return detect_one(t.detect);
    }
    let bin = if t.bin.is_empty() { t.name } else { t.bin };
    // 分平台候选探测：两分支均为尾表达式，规避 needless_bool / unused_mut 等平台相关 lint。
    #[cfg(windows)]
    {
        let mut candidates = vec![bin.to_string()];
        candidates.extend([
            format!("{bin}.exe"),
            format!("{bin}.cmd"),
            format!("{bin}.bat"),
        ]);
        candidates.iter().any(|c| which_bin(c).is_some())
    }
    #[cfg(not(windows))]
    {
        which_bin(bin).is_some()
    }
}

/// 宿主助手（ruoyi-hostd）探测：外部特权助手二进制或 socket；否则内嵌执行器。
pub fn hostd_info(state: &AppState) -> Value {
    let socket =
        std::env::var("RUOYI_HOSTD_SOCKET").unwrap_or_else(|_| "/run/ruoyi/hostd.sock".into());
    let binary = which_bin("ruoyi-hostd");
    let socket_exists = PathBuf::from(&socket).exists();
    let privileged = state.config.hostd_enabled && (binary.is_some() || socket_exists);
    let (mode, running, banner) = if privileged {
        (
            "privileged",
            true,
            format!(
                "宿主助手运行中（{}）",
                if socket_exists {
                    socket.clone()
                } else {
                    binary
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default()
                }
            ),
        )
    } else if state.config.hostd_enabled {
        (
            "embedded",
            false,
            "宿主助手未运行（未安装 ruoyi-hostd，或当前是 Docker 部署）".to_string(),
        )
    } else {
        ("embedded", false, "内嵌执行器模式（单二进制）：宿主作业由当前进程执行；安装 ruoyi-hostd 并设置 RUOYI_HOSTD_ENABLED=true 可切换特权助手".to_string())
    };
    json!({
        "mode": mode,
        "hostdEnabled": state.config.hostd_enabled,
        "running": running,
        "banner": banner,
        "socket": socket,
        "binary": binary.map(|p| p.display().to_string()),
        "note": "单二进制架构下宿主作业由内嵌 hostd 执行器执行；设置 RUOYI_HOSTD_ENABLED=true 表示由外部特权助手接管（状态展示）"
    })
}

/// 108 项工具体检（缓存 30 秒；`refresh=true` 强制刷新）。
pub async fn inventory(state: &AppState, refresh: bool) -> Value {
    if !refresh {
        let cache = state.hostenv_cache.lock();
        if let Some((at, val)) = cache.as_ref() {
            if at.elapsed() < Duration::from_secs(30) {
                return val.clone();
            }
        }
    }
    let defs: Vec<&'static ToolDef> = CATALOG.iter().collect();
    let mut handles = tokio::task::JoinSet::new();
    for (idx, t) in defs.iter().enumerate() {
        let t = (*t).clone();
        handles.spawn(async move {
            let available = tokio::task::spawn_blocking(move || tool_available(&t))
                .await
                .unwrap_or(false);
            (idx, available)
        });
    }
    let mut avail = vec![false; defs.len()];
    while let Some(res) = handles.join_next().await {
        if let Ok((idx, ok)) = res {
            if idx < avail.len() {
                avail[idx] = ok;
            }
        }
    }
    let mut tools = Vec::with_capacity(defs.len());
    let mut avail_count = 0usize;
    let mut missing_names: Vec<String> = Vec::new();
    let mut available_summary: Vec<String> = Vec::new();
    for (i, t) in defs.iter().enumerate() {
        let ok = avail[i];
        if ok {
            avail_count += 1;
            let bin = if t.bin.is_empty() { t.name } else { t.bin };
            available_summary.push(if t.purpose.is_empty() {
                bin.to_string()
            } else {
                format!("{bin}: {}", t.purpose)
            });
        } else {
            missing_names.push(t.name.to_string());
        }
        tools.push(json!({
            "id": if t.bin.is_empty() { t.name } else { t.bin },
            "name": t.name,
            "bin": if t.bin.is_empty() { t.name } else { t.bin },
            "category": t.category,
            "kind": t.kind,
            "purpose": t.purpose,
            "available": ok,
            "status": if ok { "available" } else { "missing" },
            "installable": t.kind != "manual",
            "install": if ok { String::new() } else { install_hint(t) },
            "autoInstallCmd": if ok { None } else { auto_install_cmd(t) }
        }));
    }
    let mut categories = Vec::new();
    for (code, label) in CATEGORY_ORDER {
        let list: Vec<Value> = tools
            .iter()
            .filter(|t| t["category"].as_str() == Some(*code))
            .cloned()
            .collect();
        let cat_avail = list
            .iter()
            .filter(|t| t["available"].as_bool().unwrap_or(false))
            .count();
        categories.push(json!({
            "code": code,
            "label": label,
            "total": list.len(),
            "available": cat_avail,
            "missing": list.len() - cat_avail,
            "tools": list
        }));
    }
    let total = defs.len();
    let (install_proxy, install_apt, install_pypi) = {
        let st = state.settings.lock();
        (
            st.get("biz.install.proxy").cloned().unwrap_or_default(),
            st.get("biz.install.apt").cloned().unwrap_or_default(),
            st.get("biz.install.pypi").cloned().unwrap_or_default(),
        )
    };
    let installer_available = state.config.allow_install;
    let installer_reason = if installer_available {
        if state.config.host_install_cmd.is_empty() {
            "内嵌执行器模式：缺失工具按目录内置安装配方自动安装（apt / pip / GitHub Release / 安装脚本）"
                .to_string()
        } else {
            format!(
                "内嵌执行器模式：优先使用安装命令模板 `{}`",
                state.config.host_install_cmd
            )
        }
    } else {
        "未开启自动安装：设置 RUOYI_ALLOW_INSTALL=true 后可由宿主执行器自动安装缺失工具".to_string()
    };
    let mut val = json!({
        "total": total,
        "available": avail_count,
        "missing": total - avail_count,
        "summary": {
            "available": available_summary,
            "missing": missing_names,
            "hint": "available 是本机 PATH/路径/Python 模块可直接调用的工具（命令名: 用途）；missing 是本机缺失工具，不要臆测其存在"
        },
        "categories": categories,
        "tools": tools,
        "hostd": hostd_info(state),
        "deployMode": "host",
        "installer": {
            "available": installer_available,
            "reason": installer_reason,
            "proxy": install_proxy,
            "sources": { "apt": install_apt, "pypi": install_pypi },
            "sourcesSupported": true,
            "upgradeRequired": false
        }
    });
    *state.hostenv_cache.lock() = Some((Instant::now(), val.clone()));
    // 能力探测不缓存（凭据/配置变化即时可见）
    val["capabilities"] = json!(crate::capabilities::capabilities(state).await);
    val
}

/// 预热宿主环境体检缓存（内部复用 30 秒缓存；供异步调用方在调用同步 `agent_tool_note` 前使用）。
/// 返回体检结果 JSON（缓存命中时直接返回缓存快照）。
pub async fn warm_cache(state: &AppState) -> Value {
    inventory(state, false).await
}

/// 从已缓存的体检结果生成纯文本「本机可用工具」清单（对齐原版 `hosttools.SummaryText`）。
///
/// 只列已探测可用的工具及用途（缺失项只给数量，避免每轮在 system prompt 里刷安装提示烧 token）。
/// 同步函数，不触发子进程探测，因此可在任意同步上下文安全调用；缓存未预热时返回空串。
/// 文案保持对两类读者都准确：工具由执行型 Agent 经 `bash`（或 `run_tool` 白名单）调用。
pub fn cached_summary_text(state: &AppState, max_chars: usize) -> String {
    let cache = state.hostenv_cache.lock();
    let Some((_, val)) = cache.as_ref() else {
        return String::new();
    };
    let summary = &val["summary"];
    let avail_lines: Vec<String> = summary["available"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str())
                .map(|s| {
                    // summary.available 格式为 "bin: purpose"，统一渲染为 "✓ bin —— purpose"。
                    match s.split_once(": ") {
                        Some((bin, purpose)) if !purpose.is_empty() => {
                            format!("✓ {bin} —— {purpose}")
                        }
                        _ => format!("✓ {s}"),
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    let total = val["total"].as_u64().unwrap_or(108);
    let available = val["available"]
        .as_u64()
        .unwrap_or(avail_lines.len() as u64);
    let missing = total.saturating_sub(available);
    let header = format!(
        "\n\n[本机宿主环境工具（已探测可用 {available}/{total} 个，缺失 {missing} 个）——以下命令可由执行型 Agent 直接经 bash 调用（在 run_tool 白名单内的也可用 run_tool）；可按用途挑选对口工具，不要只凭名字猜测，也不要用 python 从零造轮子]\n"
    );
    let footer = "\n注意：只使用上面列出的可用工具或确认 PATH 中存在的命令，不要臆测未列出的工具已安装；不要自行安装缺失工具（需要时在 record_fact / 小结中写明缺失工具名，提醒运营者在「宿主环境」页安装，或由 hostfix 处理）。";
    let mut out = header;
    if avail_lines.is_empty() {
        out.push_str(
            "（当前未探测到目录内的可用外部工具，请勿臆测本机已安装 nmap/nuclei 等二进制）",
        );
    } else {
        let budget = max_chars.saturating_sub(out.chars().count() + footer.chars().count() + 48);
        let mut used = 0usize;
        let mut shown = 0usize;
        for line in &avail_lines {
            let cost = line.chars().count() + 1;
            if used + cost > budget {
                break;
            }
            used += cost;
            out.push_str(line);
            out.push('\n');
            shown += 1;
        }
        if shown < avail_lines.len() {
            out.push_str(&format!(
                "…（另有 {} 个可用工具因长度预算省略）\n",
                avail_lines.len() - shown
            ));
        }
    }
    out.push_str(footer);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_size_and_all_categories() {
        assert_eq!(CATALOG.len(), 108);
        let mut seen = std::collections::HashSet::new();
        for t in CATALOG {
            assert!(
                CATEGORY_ORDER.iter().any(|(c, _)| *c == t.category),
                "{} 分类非法 {}",
                t.name,
                t.category
            );
            seen.insert(t.category);
        }
        assert!(seen.len() >= 10, "categories used = {}", seen.len());
        assert!(find_tool("nmap").is_some());
        assert!(find_tool("chromium").is_some());
        assert!(
            find_tool("magick")
                .map(|t| t.name == "imagemagick")
                .unwrap_or(false)
        );
    }
}
