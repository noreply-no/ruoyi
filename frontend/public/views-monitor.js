// 系统监控视图（在线用户/操作日志/登录日志/服务监控）— 全部界面文案走 t()/tf() 国际化。
export function registerMonitorViews(ctx) {
  const { views, api, esc, dataTable, badge, toast, navigate, t, tf } = ctx;

  views.online = async (el) => {
    const res = await api("/monitor/online/list");
    el.innerHTML =
      '<div class="card"><div class="card-head"><b>' + t("monitor.online.title", "在线用户（会话持久化于 PostgreSQL sys_session）") + '</b></div><div class="card-body">' +
      dataTable(
        [
          t("monitor.online.col.tokenId", "tokenId"),
          t("monitor.online.col.userName", "用户名"),
          t("monitor.online.col.dept", "部门"),
          "IP",
          t("monitor.online.col.browser", "浏览器"),
          t("monitor.online.col.os", "系统"),
          t("monitor.online.col.loginTime", "登录时间"),
          t("common.actions", "操作"),
        ],
        res.rows || [],
        (s) =>
          '<tr><td class="mono">' + esc(s.tokenId) + "</td><td>" + esc(s.userName) + "</td><td>" + esc(s.deptName) + '</td><td class="mono">' + esc(s.ipaddr) + "</td><td>" + esc(s.browser) + "</td><td>" + esc(s.os) + '</td><td class="mono">' + esc(s.loginTime) + '</td><td><button class="btn btn-sm btn-danger" data-kick="' + esc(s.tokenId) + '">' + t("monitor.online.kick", "强退") + "</button></td></tr>",
      ) +
      "</div></div>";
    el.onclick = async (ev) => {
      const btn = ev.target.closest("button");
      if (!btn || !btn.dataset.kick) return;
      try {
        await api("/monitor/online/" + encodeURIComponent(btn.dataset.kick), { method: "DELETE" });
        toast(t("monitor.online.kickOk", "强退成功"));
        navigate("online");
      } catch (e) {
        toast(e.message, "err");
      }
    };
  };

  views.operlog = async (el) => {
    const res = await api("/monitor/operlog/list?pageSize=50");
    el.innerHTML =
      '<div class="card"><div class="card-head"><b>' + tf("monitor.operlog.title", "操作日志（共 {n}）", { n: res.total ?? 0 }) + '</b></div><div class="card-body">' +
      dataTable(
        [
          t("common.id", "ID"),
          t("monitor.operlog.col.module", "模块"),
          t("monitor.operlog.col.method", "请求方式"),
          t("monitor.operlog.col.operator", "操作人"),
          "URL",
          "IP",
          t("common.status", "状态"),
          t("monitor.operlog.col.cost", "耗时(ms)"),
          t("monitor.operlog.col.time", "时间"),
        ],
        res.rows || [],
        (o) =>
          "<tr><td>" + o.operId + "</td><td>" + esc(o.title) + "</td><td>" + esc(o.requestMethod) + "</td><td>" + esc(o.operName) + '</td><td class="mono">' + esc(o.operUrl) + '</td><td class="mono">' + esc(o.operIp) + "</td><td>" + (o.status === 0 ? t("common.success", "成功") : t("common.fail", "失败")) + "</td><td>" + o.costTime + '</td><td class="mono">' + esc(o.operTime) + "</td></tr>",
      ) +
      "</div></div>";
  };

  views.logininfor = async (el) => {
    const res = await api("/monitor/logininfor/list?pageSize=50");
    el.innerHTML =
      '<div class="card"><div class="card-head"><b>' + tf("monitor.logininfor.title", "登录日志（共 {n}）", { n: res.total ?? 0 }) + '</b></div><div class="card-body">' +
      dataTable(
        [
          t("common.id", "ID"),
          t("monitor.logininfor.col.userName", "用户名"),
          "IP",
          t("monitor.online.col.browser", "浏览器"),
          t("monitor.online.col.os", "系统"),
          t("common.status", "状态"),
          t("monitor.logininfor.col.message", "消息"),
          t("monitor.operlog.col.time", "时间"),
        ],
        res.rows || [],
        (l) =>
          "<tr><td>" + l.infoId + "</td><td>" + esc(l.userName) + '</td><td class="mono">' + esc(l.ipaddr) + "</td><td>" + esc(l.browser) + "</td><td>" + esc(l.os) + "</td><td>" + badge(l.status === "0" ? t("common.success", "成功") : t("common.fail", "失败"), l.status === "0" ? "st-completed" : "st-failed") + "</td><td>" + esc(l.msg) + '</td><td class="mono">' + esc(l.loginTime) + "</td></tr>",
      ) +
      "</div></div>";
  };

  views.server = async (el) => {
    const r = await api("/monitor/server");
    el.innerHTML =
      '<div class="stat-grid">' +
      '<div class="stat"><div class="stat-label">' + t("monitor.server.service", "服务") + '</div><div class="stat-num" style="font-size:20px">' + esc(r.jvm?.name) + " " + esc(r.jvm?.version) + '</div><div class="stat-sub">' + t("monitor.server.uptime", "运行时长") + " " + esc(r.jvm?.runTime) + "</div></div>" +
      '<div class="stat"><div class="stat-label">' + t("monitor.server.cpu", "CPU 核心") + '</div><div class="stat-num">' + (r.cpu?.cpuNum ?? 0) + "</div></div>" +
      '<div class="stat"><div class="stat-label">' + t("monitor.server.os", "操作系统") + '</div><div class="stat-num" style="font-size:20px">' + esc(r.sys?.osName) + " / " + esc(r.sys?.osArch) + '</div><div class="stat-sub">' + esc(r.sys?.computerName) + "</div></div>" +
      '<div class="stat"><div class="stat-label">' + t("monitor.server.startTime", "启动时间") + '</div><div class="stat-num" style="font-size:18px">' + esc(r.jvm?.startTime) + "</div></div>" +
      "</div>" +
      '<div class="card"><div class="card-head"><b>' + t("monitor.server.info", "服务器信息（/monitor/server）") + '</b></div><div class="card-body"><pre class="code">' + esc(JSON.stringify(r, null, 2)) + "</pre></div></div>";
  };
}
