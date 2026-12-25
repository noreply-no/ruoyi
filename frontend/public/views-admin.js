// 系统管理视图（用户 / 角色 / 字典 / 参数 / 公告）— 独立 ES Module；全部界面文案走 t()/tf() 国际化。
export function registerAdminViews({ views, state, api, esc, dataTable, badge, toast, openModal, closeModal, navigate, t, tf, $ }) {
  const statusBadge = (s) => badge(s === "0" ? t("common.normal", "正常") : t("common.disabled", "停用"), s === "0" ? "st-completed" : "st-failed");
  const yesNo = (v) => (v ? t("common.yes", "是") : t("common.no", "否"));

  views.users = async (el) => {
    const [res, roles] = await Promise.all([api("/system/user/list?pageSize=100"), api("/system/role/optionselect").catch(() => ({ data: [] }))]);
    const rows = res.rows || [];
    const roleOpts = roles.data || [];
    const roleSelect = (selected) =>
      '<select id="uf-roles" multiple size="4">' +
      roleOpts.map((r) => '<option value="' + r.roleId + '"' + ((selected || []).includes(r.roleId) ? " selected" : "") + ">" + esc(r.roleName) + " (" + esc(r.roleKey) + ")</option>").join("") +
      "</select>";
    el.innerHTML =
      '<div class="card"><div class="card-head"><b>' + tf("admin.users.title", "用户管理（共 {n}）", { n: res.total ?? 0 }) + '</b><button class="btn btn-sm btn-primary" id="u-add">' + t("admin.users.add", "＋ 新增用户") + '</button></div><div class="card-body">' +
      dataTable(
        [
          t("common.id", "ID"),
          t("admin.users.col.userName", "用户名"),
          t("admin.users.col.nickName", "昵称"),
          t("admin.users.col.dept", "部门"),
          t("admin.users.col.phone", "手机号"),
          t("admin.users.col.email", "邮箱"),
          t("common.status", "状态"),
          t("admin.users.col.roles", "角色"),
          t("admin.users.col.createTime", "创建时间"),
          t("common.actions", "操作"),
        ],
        rows,
        (u) =>
          "<tr><td>" + u.userId + "</td><td><b>" + esc(u.userName) + "</b></td><td>" + esc(u.nickName) + "</td><td>" + esc((u.dept && u.dept.deptName) || "") + "</td><td>" + esc(u.phonenumber || "") + "</td><td>" + esc(u.email || "") + "</td><td>" + statusBadge(u.status) + "</td><td>" + esc((u.roles || []).map((r) => r.roleName).join(",")) + '</td><td class="mono">' + esc(u.createTime) + '</td><td class="ops"><button class="btn btn-sm" data-uedit="' + u.userId + '">' + t("common.edit", "编辑") + '</button><button class="btn btn-sm" data-ureset="' + u.userId + '">' + t("admin.users.resetPwd", "重置密码") + '</button><button class="btn btn-sm" data-ustatus="' + u.userId + '" data-st="' + (u.status === "0" ? "1" : "0") + '">' + (u.status === "0" ? t("common.disabled", "停用") : t("common.enable", "启用")) + '</button><button class="btn btn-sm btn-danger" data-udel="' + u.userId + '">' + t("common.delete", "删除") + "</button></td></tr>",
      ) +
      "</div></div>";
    const openUser = (u) => {
      const isEdit = !!u;
      const sel = isEdit ? (u.roles || []).map((r) => r.roleId) : [];
      openModal(
        isEdit ? tf("admin.users.editTitle", "编辑用户 #{id}", { id: u.userId }) : t("admin.users.addTitle", "新增用户"),
        '<div class="form-stack">' +
          (isEdit ? "" : "<label>" + t("admin.users.field.userName", "用户名") + '<input id="uf-name"/></label>') +
          '<div class="form-row"><label>' + t("admin.users.field.nickName", "昵称") + '<input id="uf-nick" value="' + esc(u ? u.nickName : "") + '"/></label><label>' + t("admin.users.field.phone", "手机号") + '<input id="uf-phone" value="' + esc(u ? u.phonenumber || "" : "") + '"/></label></div>' +
          '<div class="form-row"><label>' + t("admin.users.field.email", "邮箱") + '<input id="uf-email" value="' + esc(u ? u.email || "" : "") + '"/></label>' +
          (isEdit ? "" : "<label>" + t("admin.users.field.password", "初始密码") + '<input id="uf-pwd" placeholder="' + esc(t("admin.users.field.passwordPlaceholder", "留空使用默认初始密码")) + '"/></label>') +
          "</div>" +
          '<div class="form-row"><label>' + t("common.status", "状态") + '<select id="uf-status"><option value="0"' + (!u || u.status === "0" ? " selected" : "") + ">" + t("common.normal", "正常") + '</option><option value="1"' + (u && u.status === "1" ? " selected" : "") + ">" + t("common.disabled", "停用") + "</option></select></label><label>" + t("admin.users.field.roles", "角色（可多选）") + roleSelect(sel) + "</label></div>" +
          '<div class="ops"><button class="btn btn-primary" id="uf-save">' + t("common.save", "保存") + "</button></div></div>",
      );
      $("#uf-save").onclick = async () => {
        try {
          const roleIds = Array.from($("#uf-roles").selectedOptions).map((o) => Number(o.value));
          const body = { nickName: $("#uf-nick").value.trim(), phonenumber: $("#uf-phone").value.trim(), email: $("#uf-email").value.trim(), status: $("#uf-status").value, roleIds };
          if (isEdit) {
            body.userId = u.userId;
            await api("/system/user", { method: "PUT", body });
          } else {
            body.userName = $("#uf-name").value.trim();
            const p = $("#uf-pwd").value;
            if (p) body.password = p;
            await api("/system/user", { method: "POST", body });
          }
          toast(t("common.saved", "已保存"));
          closeModal();
          navigate("users");
        } catch (e) { toast(e.message, "err"); }
      };
    };
    $("#u-add").onclick = () => openUser(null);
    el.onclick = async (ev) => {
      const btn = ev.target.closest("button");
      if (!btn) return;
      const d = btn.dataset;
      try {
        if (d.uedit) {
          const u = rows.find((x) => String(x.userId) === d.uedit);
          if (u) openUser(u);
        } else if (d.ureset) {
          const pwd = prompt(t("admin.users.resetPrompt", "输入新密码（8-64 位，含字母与数字）"));
          if (!pwd) return;
          const r = await api("/system/user/resetPwd", { method: "PUT", body: { userId: Number(d.ureset), password: pwd } });
          toast(r.msg || t("admin.users.resetOk", "重置成功"));
        } else if (d.ustatus) {
          const r = await api("/system/user/changeStatus", { method: "PUT", body: { userId: Number(d.ustatus), status: d.st } });
          toast(r.msg || t("admin.users.statusOk", "状态已修改"));
          navigate("users");
        } else if (d.udel) {
          if (!confirm(t("admin.users.deleteConfirm", "确认删除该用户？"))) return;
          await api("/system/user/" + d.udel, { method: "DELETE" });
          toast(t("common.deleted", "删除成功"));
          navigate("users");
        }
      } catch (e) { toast(e.message, "err"); }
    };
  };

  views.roles = async (el) => {
    const res = await api("/system/role/list?pageSize=100");
    const rows = res.rows || [];
    el.innerHTML =
      '<div class="card"><div class="card-head"><b>' + tf("admin.roles.title", "角色管理（共 {n}）", { n: res.total ?? 0 }) + '</b><button class="btn btn-sm btn-primary" id="ro-add">' + t("admin.roles.add", "＋ 新增角色") + '</button></div><div class="card-body">' +
      dataTable(
        [
          t("common.id", "ID"),
          t("admin.roles.col.roleName", "角色名称"),
          t("admin.roles.col.roleKey", "权限字符"),
          t("admin.roles.col.roleSort", "排序"),
          t("admin.roles.col.dataScope", "数据范围"),
          t("common.status", "状态"),
          t("common.remark", "备注"),
          t("common.actions", "操作"),
        ],
        rows,
        (r) =>
          "<tr><td>" + r.roleId + "</td><td><b>" + esc(r.roleName) + '</b></td><td class="mono">' + esc(r.roleKey) + "</td><td>" + r.roleSort + "</td><td>" + esc(r.dataScope) + "</td><td>" + statusBadge(r.status) + "</td><td>" + esc(r.remark || "") + '</td><td class="ops"><button class="btn btn-sm" data-roedit="' + r.roleId + '">' + t("common.edit", "编辑") + '</button><button class="btn btn-sm" data-rost="' + r.roleId + '" data-st="' + (r.status === "0" ? "1" : "0") + '">' + (r.status === "0" ? t("common.disabled", "停用") : t("common.enable", "启用")) + '</button><button class="btn btn-sm btn-danger" data-rodel="' + r.roleId + '">' + t("common.delete", "删除") + "</button></td></tr>",
      ) +
      "</div></div>";
    const openRole = (r) => {
      const isEdit = !!r;
      openModal(
        isEdit ? tf("admin.roles.editTitle", "编辑角色 #{id}", { id: r.roleId }) : t("admin.roles.addTitle", "新增角色"),
        '<div class="form-stack"><div class="form-row"><label>' + t("admin.roles.col.roleName", "角色名称") + '<input id="rf-name" value="' + esc(r ? r.roleName : "") + '"/></label><label>' + t("admin.roles.col.roleKey", "权限字符") + '<input id="rf-key" value="' + esc(r ? r.roleKey : "") + '"/></label></div>' +
          '<div class="form-row"><label>' + t("admin.roles.col.roleSort", "排序") + '<input id="rf-sort" value="' + esc(r ? r.roleSort : 0) + '"/></label><label>' + t("common.status", "状态") + '<select id="rf-status"><option value="0"' + (!r || r.status === "0" ? " selected" : "") + ">" + t("common.normal", "正常") + '</option><option value="1"' + (r && r.status === "1" ? " selected" : "") + ">" + t("common.disabled", "停用") + "</option></select></label></div>" +
          "<label>" + t("common.remark", "备注") + '<input id="rf-remark" value="' + esc(r ? r.remark || "" : "") + '"/></label>' +
          '<div class="ops"><button class="btn btn-primary" id="rf-save">' + t("common.save", "保存") + "</button></div></div>",
      );
      $("#rf-save").onclick = async () => {
        try {
          const body = { roleName: $("#rf-name").value.trim(), roleKey: $("#rf-key").value.trim(), roleSort: Number($("#rf-sort").value) || 0, status: $("#rf-status").value, remark: $("#rf-remark").value.trim() };
          if (isEdit) { body.roleId = r.roleId; await api("/system/role", { method: "PUT", body }); }
          else await api("/system/role", { method: "POST", body });
          toast(t("common.saved", "已保存"));
          closeModal();
          navigate("roles");
        } catch (e) { toast(e.message, "err"); }
      };
    };
    $("#ro-add").onclick = () => openRole(null);
    el.onclick = async (ev) => {
      const btn = ev.target.closest("button");
      if (!btn) return;
      const d = btn.dataset;
      try {
        if (d.roedit) {
          const r = rows.find((x) => String(x.roleId) === d.roedit);
          if (r) openRole(r);
        } else if (d.rost) {
          const r = await api("/system/role/changeStatus", { method: "PUT", body: { roleId: Number(d.rost), status: d.st } });
          toast(r.msg || t("admin.users.statusOk", "状态已修改"));
          navigate("roles");
        } else if (d.rodel) {
          if (!confirm(t("admin.roles.deleteConfirm", "确认删除该角色？"))) return;
          await api("/system/role/" + d.rodel, { method: "DELETE" });
          toast(t("common.deleted", "删除成功"));
          navigate("roles");
        }
      } catch (e) { toast(e.message, "err"); }
    };
  };

  views.dicts = async (el) => {
    const res = await api("/system/dict/type/list?pageSize=100");
    const types = res.rows || [];
    if (!state.dictType || !types.some((x) => x.dictType === state.dictType)) state.dictType = types.length ? types[0].dictType : "";
    const curType = state.dictType;
    let dataRows = [];
    if (curType) {
      const dr = await api("/system/dict/data/list?pageSize=100&dictType=" + encodeURIComponent(curType)).catch(() => ({ rows: [] }));
      dataRows = dr.rows || [];
    }
    el.innerHTML =
      '<div class="split"><div class="card"><div class="card-head"><b>' + tf("admin.dicts.typesTitle", "字典类型（{n}）", { n: types.length }) + '</b><button class="btn btn-sm btn-primary" id="dt-add">' + t("admin.dicts.addType", "＋ 新增类型") + '</button></div><div class="card-body">' +
      dataTable(
        [t("common.id", "ID"), t("admin.dicts.col.dictName", "字典名称"), t("admin.dicts.col.dictType", "字典类型"), t("common.status", "状态"), t("common.remark", "备注"), t("common.actions", "操作")],
        types,
        (d) =>
          "<tr><td>" + d.dictId + "</td><td>" + esc(d.dictName) + '</td><td class="mono">' + esc(d.dictType) + "</td><td>" + statusBadge(d.status) + "</td><td>" + esc(d.remark || "") + '</td><td class="ops"><button class="btn btn-sm ' + (d.dictType === curType ? "btn-primary" : "") + '" data-dtsel="' + esc(d.dictType) + '">' + t("admin.dicts.dataBtn", "数据") + '</button><button class="btn btn-sm" data-dtedit="' + d.dictId + '">' + t("common.edit", "编辑") + '</button><button class="btn btn-sm btn-danger" data-dtdel="' + d.dictId + '">' + t("common.delete", "删除") + "</button></td></tr>",
        t("admin.dicts.emptyTypes", "暂无字典类型"),
      ) +
      "</div></div>" +
      '<div class="card"><div class="card-head"><b>' + tf("admin.dicts.dataTitle", "字典数据 · {type}", { type: curType || t("admin.dicts.noType", "未选择") }) + '</b><button class="btn btn-sm btn-primary" id="dd-add">' + t("admin.dicts.addData", "＋ 新增数据") + '</button></div><div class="card-body">' +
      dataTable(
        [t("admin.dicts.col.code", "编码"), t("admin.dicts.col.label", "标签"), t("admin.dicts.col.value", "键值"), t("admin.dicts.col.sort", "排序"), t("common.status", "状态"), t("common.remark", "备注"), t("common.actions", "操作")],
        dataRows,
        (d) =>
          "<tr><td>" + d.dictCode + "</td><td><b>" + esc(d.dictLabel) + '</b></td><td class="mono">' + esc(d.dictValue) + "</td><td>" + d.dictSort + "</td><td>" + statusBadge(d.status) + "</td><td>" + esc(d.remark || "") + '</td><td class="ops"><button class="btn btn-sm" data-ddedit="' + d.dictCode + '">' + t("common.edit", "编辑") + '</button><button class="btn btn-sm btn-danger" data-dddel="' + d.dictCode + '">' + t("common.delete", "删除") + "</button></td></tr>",
        t("admin.dicts.emptyData", "暂无字典数据"),
      ) +
      "</div></div></div>";
    const openType = (d) => {
      const isEdit = !!d;
      openModal(
        isEdit ? tf("admin.dicts.editTypeTitle", "编辑字典类型 #{id}", { id: d.dictId }) : t("admin.dicts.addTypeTitle", "新增字典类型"),
        '<div class="form-stack"><div class="form-row"><label>' + t("admin.dicts.col.dictName", "字典名称") + '<input id="dtf-name" value="' + esc(d ? d.dictName : "") + '"/></label><label>' + t("admin.dicts.col.dictType", "字典类型") + '<input id="dtf-type" value="' + esc(d ? d.dictType : "") + '"/></label></div>' +
          '<div class="form-row"><label>' + t("common.status", "状态") + '<select id="dtf-status"><option value="0"' + (!d || d.status === "0" ? " selected" : "") + ">" + t("common.normal", "正常") + '</option><option value="1"' + (d && d.status === "1" ? " selected" : "") + ">" + t("common.disabled", "停用") + "</option></select></label><label>" + t("common.remark", "备注") + '<input id="dtf-remark" value="' + esc(d ? d.remark || "" : "") + '"/></label></div>' +
          '<div class="ops"><button class="btn btn-primary" id="dtf-save">' + t("common.save", "保存") + "</button></div></div>",
      );
      $("#dtf-save").onclick = async () => {
        try {
          const body = { dictName: $("#dtf-name").value.trim(), dictType: $("#dtf-type").value.trim(), status: $("#dtf-status").value, remark: $("#dtf-remark").value.trim() };
          if (isEdit) { body.dictId = d.dictId; await api("/system/dict/type", { method: "PUT", body }); }
          else await api("/system/dict/type", { method: "POST", body });
          toast(t("common.saved", "已保存"));
          closeModal();
          navigate("dicts");
        } catch (e) { toast(e.message, "err"); }
      };
    };
    const openData = (d) => {
      const isEdit = !!d;
      openModal(
        isEdit ? tf("admin.dicts.editDataTitle", "编辑字典数据 #{id}", { id: d.dictCode }) : tf("admin.dicts.addDataTitle", "新增字典数据（{type}）", { type: curType }),
        '<div class="form-stack"><div class="form-row"><label>' + t("admin.dicts.col.label", "标签") + '<input id="ddf-label" value="' + esc(d ? d.dictLabel : "") + '"/></label><label>' + t("admin.dicts.col.value", "键值") + '<input id="ddf-value" value="' + esc(d ? d.dictValue : "") + '"/></label></div>' +
          '<div class="form-row"><label>' + t("admin.dicts.col.sort", "排序") + '<input id="ddf-sort" value="' + esc(d ? d.dictSort : 0) + '"/></label><label>' + t("common.status", "状态") + '<select id="ddf-status"><option value="0"' + (!d || d.status === "0" ? " selected" : "") + ">" + t("common.normal", "正常") + '</option><option value="1"' + (d && d.status === "1" ? " selected" : "") + ">" + t("common.disabled", "停用") + "</option></select></label></div>" +
          "<label>" + t("common.remark", "备注") + '<input id="ddf-remark" value="' + esc(d ? d.remark || "" : "") + '"/></label>' +
          '<div class="ops"><button class="btn btn-primary" id="ddf-save">' + t("common.save", "保存") + "</button></div></div>",
      );
      $("#ddf-save").onclick = async () => {
        try {
          const body = { dictLabel: $("#ddf-label").value.trim(), dictValue: $("#ddf-value").value.trim(), dictSort: Number($("#ddf-sort").value) || 0, dictType: curType, status: $("#ddf-status").value, remark: $("#ddf-remark").value.trim() };
          if (isEdit) { body.dictCode = d.dictCode; await api("/system/dict/data", { method: "PUT", body }); }
          else await api("/system/dict/data", { method: "POST", body });
          toast(t("common.saved", "已保存"));
          closeModal();
          navigate("dicts");
        } catch (e) { toast(e.message, "err"); }
      };
    };
    $("#dt-add").onclick = () => openType(null);
    $("#dd-add").onclick = () => {
      if (!curType) return toast(t("admin.dicts.selectTypeFirst", "请先选择字典类型"), "err");
      openData(null);
    };
    el.onclick = async (ev) => {
      const btn = ev.target.closest("button");
      if (!btn) return;
      const d = btn.dataset;
      try {
        if (d.dtsel) {
          state.dictType = d.dtsel;
          return navigate("dicts");
        }
        if (d.dtedit) {
          const item = types.find((x) => String(x.dictId) === d.dtedit);
          if (item) openType(item);
        } else if (d.dtdel) {
          if (!confirm(t("admin.dicts.deleteTypeConfirm", "删除字典类型？"))) return;
          await api("/system/dict/type/" + d.dtdel, { method: "DELETE" });
          toast(t("common.deleted", "删除成功"));
          navigate("dicts");
        } else if (d.ddedit) {
          const item = dataRows.find((x) => String(x.dictCode) === d.ddedit);
          if (item) openData(item);
        } else if (d.dddel) {
          if (!confirm(t("admin.dicts.deleteDataConfirm", "删除字典数据？"))) return;
          await api("/system/dict/data/" + d.dddel, { method: "DELETE" });
          toast(t("common.deleted", "删除成功"));
          navigate("dicts");
        }
      } catch (e) { toast(e.message, "err"); }
    };
  };

  views.configs = async (el) => {
    const res = await api("/system/config/list?pageSize=100");
    const rows = res.rows || [];
    el.innerHTML =
      '<div class="card"><div class="card-head"><b>' + tf("admin.configs.title", "参数设置（共 {n}）", { n: res.total ?? 0 }) + '</b><button class="btn btn-sm btn-primary" id="cf-add">' + t("admin.configs.add", "＋ 新增参数") + '</button></div><div class="card-body">' +
      dataTable(
        [t("common.id", "ID"), t("admin.configs.col.name", "参数名称"), t("admin.configs.col.key", "参数键名"), t("admin.configs.col.value", "参数键值"), t("admin.configs.col.builtin", "系统内置"), t("common.actions", "操作")],
        rows,
        (c) =>
          "<tr><td>" + c.configId + "</td><td>" + esc(c.configName) + '</td><td class="mono">' + esc(c.configKey) + '</td><td class="mono">' + esc(c.configValue) + "</td><td>" + yesNo(c.configType === "Y") + '</td><td class="ops"><button class="btn btn-sm" data-cfedit="' + c.configId + '">' + t("common.edit", "编辑") + '</button><button class="btn btn-sm btn-danger" data-cfdel="' + c.configId + '">' + t("common.delete", "删除") + "</button></td></tr>",
      ) +
      "</div></div>";
    const openCfg = (c) => {
      const isEdit = !!c;
      openModal(
        isEdit ? tf("admin.configs.editTitle", "编辑参数 #{id}", { id: c.configId }) : t("admin.configs.addTitle", "新增参数"),
        '<div class="form-stack"><div class="form-row"><label>' + t("admin.configs.col.name", "参数名称") + '<input id="cff-name" value="' + esc(c ? c.configName : "") + '"/></label><label>' + t("admin.configs.col.key", "参数键名") + '<input id="cff-key" value="' + esc(c ? c.configKey : "") + '"/></label></div>' +
          "<label>" + t("admin.configs.col.value", "参数键值") + '<input id="cff-val" value="' + esc(c ? c.configValue : "") + '"/></label>' +
          '<div class="form-row"><label>' + t("admin.configs.col.builtin", "系统内置") + '<select id="cff-type"><option value="N"' + (!c || c.configType !== "Y" ? " selected" : "") + ">" + t("common.no", "否") + '</option><option value="Y"' + (c && c.configType === "Y" ? " selected" : "") + ">" + t("common.yes", "是") + "</option></select></label><label>" + t("common.remark", "备注") + '<input id="cff-remark" value="' + esc(c ? c.remark || "" : "") + '"/></label></div>' +
          '<div class="ops"><button class="btn btn-primary" id="cff-save">' + t("common.save", "保存") + "</button></div></div>",
      );
      $("#cff-save").onclick = async () => {
        try {
          const body = { configName: $("#cff-name").value.trim(), configKey: $("#cff-key").value.trim(), configValue: $("#cff-val").value, configType: $("#cff-type").value, remark: $("#cff-remark").value.trim() };
          if (isEdit) { body.configId = c.configId; await api("/system/config", { method: "PUT", body }); }
          else await api("/system/config", { method: "POST", body });
          toast(t("common.saved", "已保存"));
          closeModal();
          navigate("configs");
        } catch (e) { toast(e.message, "err"); }
      };
    };
    $("#cf-add").onclick = () => openCfg(null);
    el.onclick = async (ev) => {
      const btn = ev.target.closest("button");
      if (!btn) return;
      try {
        if (btn.dataset.cfedit) {
          const c = rows.find((x) => String(x.configId) === btn.dataset.cfedit);
          if (c) openCfg(c);
        } else if (btn.dataset.cfdel) {
          if (!confirm(t("admin.configs.deleteConfirm", "确认删除该参数？"))) return;
          await api("/system/config/" + btn.dataset.cfdel, { method: "DELETE" });
          toast(t("common.deleted", "删除成功"));
          navigate("configs");
        }
      } catch (e) { toast(e.message, "err"); }
    };
  };

  views.notices = async (el) => {
    const res = await api("/system/notice/list?pageSize=100");
    const rows = res.rows || [];
    const typeLabel = (x) => (x === "2" ? t("admin.notices.typeAnnouncement", "公告") : t("admin.notices.typeNotice", "通知"));
    el.innerHTML =
      '<div class="card"><div class="card-head"><b>' + tf("admin.notices.title", "通知公告（共 {n}）", { n: res.total ?? 0 }) + '</b><button class="btn btn-sm btn-primary" id="nt-add">' + t("admin.notices.add", "＋ 新增公告") + '</button></div><div class="card-body">' +
      dataTable(
        [t("common.id", "ID"), t("admin.notices.col.title", "标题"), t("admin.notices.col.type", "类型"), t("common.status", "状态"), t("admin.notices.col.publisher", "发布人"), t("admin.notices.col.time", "时间"), t("common.actions", "操作")],
        rows,
        (n) =>
          "<tr><td>" + n.noticeId + "</td><td><b>" + esc(n.noticeTitle) + "</b></td><td>" + typeLabel(n.noticeType) + "</td><td>" + badge(n.status === "0" ? t("admin.notices.statusNormal", "正常") : t("admin.notices.statusClosed", "关闭"), n.status === "0" ? "st-completed" : "st-failed") + "</td><td>" + esc(n.createBy || "") + '</td><td class="mono">' + esc(n.createTime) + '</td><td class="ops"><button class="btn btn-sm" data-view="' + n.noticeId + '">' + t("common.view", "查看") + '</button><button class="btn btn-sm" data-ntedit="' + n.noticeId + '">' + t("common.edit", "编辑") + '</button><button class="btn btn-sm btn-danger" data-ntdel="' + n.noticeId + '">' + t("common.delete", "删除") + "</button></td></tr>",
      ) +
      "</div></div>";
    const openNotice = (n) => {
      const isEdit = !!n;
      openModal(
        isEdit ? tf("admin.notices.editTitle", "编辑公告 #{id}", { id: n.noticeId }) : t("admin.notices.addTitle", "新增公告"),
        '<div class="form-stack"><label>' + t("admin.notices.col.title", "标题") + '<input id="ntf-title" value="' + esc(n ? n.noticeTitle : "") + '"/></label>' +
          '<div class="form-row"><label>' + t("admin.notices.col.type", "类型") + '<select id="ntf-type"><option value="1"' + (!n || n.noticeType !== "2" ? " selected" : "") + ">" + t("admin.notices.typeNotice", "通知") + '</option><option value="2"' + (n && n.noticeType === "2" ? " selected" : "") + ">" + t("admin.notices.typeAnnouncement", "公告") + "</option></select></label><label>" + t("common.status", "状态") + '<select id="ntf-status"><option value="0"' + (!n || n.status === "0" ? " selected" : "") + ">" + t("admin.notices.statusNormal", "正常") + '</option><option value="1"' + (n && n.status === "1" ? " selected" : "") + ">" + t("admin.notices.statusClosed", "关闭") + "</option></select></label></div>" +
          "<label>" + t("admin.notices.col.content", "内容") + '<textarea id="ntf-content" rows="8">' + esc(n ? n.noticeContent || "" : "") + "</textarea></label>" +
          '<div class="ops"><button class="btn btn-primary" id="ntf-save">' + t("common.save", "保存") + "</button></div></div>",
        true,
      );
      $("#ntf-save").onclick = async () => {
        try {
          const body = { noticeTitle: $("#ntf-title").value.trim(), noticeType: $("#ntf-type").value, noticeContent: $("#ntf-content").value, status: $("#ntf-status").value };
          if (isEdit) { body.noticeId = n.noticeId; await api("/system/notice", { method: "PUT", body }); }
          else await api("/system/notice", { method: "POST", body });
          toast(t("common.saved", "已保存"));
          closeModal();
          navigate("notices");
        } catch (e) { toast(e.message, "err"); }
      };
    };
    $("#nt-add").onclick = () => openNotice(null);
    el.onclick = async (ev) => {
      const btn = ev.target.closest("button");
      if (!btn) return;
      const d = btn.dataset;
      try {
        if (d.view) {
          const n = rows.find((x) => String(x.noticeId) === d.view);
          if (n) openModal(n.noticeTitle, '<div class="meta-row">' + badge(typeLabel(n.noticeType), "tier") + badge(n.createTime, "tier") + '</div><div class="card"><div class="card-body">' + esc(n.noticeContent || "") + "</div></div>");
        } else if (d.ntedit) {
          const n = rows.find((x) => String(x.noticeId) === d.ntedit);
          if (n) openNotice(n);
        } else if (d.ntdel) {
          if (!confirm(t("admin.notices.deleteConfirm", "确认删除该公告？"))) return;
          await api("/system/notice/" + d.ntdel, { method: "DELETE" });
          toast(t("common.deleted", "删除成功"));
          navigate("notices");
        }
      } catch (e) { toast(e.message, "err"); }
    };
  };
}
