const api = typeof browser !== "undefined" ? browser : chrome;
const statusEl = document.getElementById("status");
const actionsEl = document.getElementById("actions");
const matchesEl = document.getElementById("matches");

async function getActiveTab() {
  const tabs = await api.tabs.query({ active: true, currentWindow: true });
  return tabs[0];
}

async function refresh() {
  actionsEl.textContent = "";
  matchesEl.textContent = "";
  const ping = await api.runtime.sendMessage({ type: "ping" });
  if (!ping || !ping.ok) {
    statusEl.textContent = "无法连接本地 bei3mat6 客户端";
    return;
  }
  if (!ping.unlocked) {
    statusEl.textContent = "桌面资料库已锁定，请先在桌面端解锁";
    return;
  }
  const tab = await getActiveTab();
  if (!tab || !tab.url) {
    statusEl.textContent = "当前标签页无可用网址";
    return;
  }
  const list = await api.runtime.sendMessage({ type: "list_matches", pageUrl: tab.url });
  if (!list || !list.ok) {
    if (list && list.errorCode === "err_unauthorized") {
      statusEl.textContent = "尚未完成与桌面端的安全配对";
      const btn = document.createElement("button");
      btn.className = "primary";
      btn.textContent = "发起配对";
      btn.onclick = async () => {
        const res = await api.runtime.sendMessage({ type: "pair_begin" });
        if (res && res.ok) {
          statusEl.textContent = `请在桌面端核对配对码：${res.sasCode}`;
        } else {
          statusEl.textContent = "配对失败：" + ((res && res.error) || "未知错误");
        }
      };
      actionsEl.appendChild(btn);
      return;
    }
    statusEl.textContent = "查询失败：" + ((list && list.error) || "未知错误");
    return;
  }
  const rows = (list.data && list.data.matches) || [];
  statusEl.textContent = rows.length ? `找到 ${rows.length} 条匹配资料` : "当前站点没有匹配的登录资料";
  for (const m of rows) {
    const row = document.createElement("div");
    row.className = "item";
    const info = document.createElement("div");
    info.textContent = `${m.title} (${m.username || "无账号"})`;
    const requestFill = async (includeTotp) => {
      const currentTab = await getActiveTab();
      if (!currentTab || currentTab.id !== tab.id || currentTab.url !== tab.url) {
        statusEl.textContent = "页面已跳转，请重新打开扩展确认站点";
        return;
      }
      let expectedOrigin, documentToken;
      try {
        expectedOrigin = new URL(currentTab.url).origin;
        const identity = await api.tabs.sendMessage(currentTab.id, { type: "document_identity" }, { frameId: 0 });
        if (!identity?.documentToken || identity.url !== currentTab.url) {
          statusEl.textContent = "页面已变化，请重新打开扩展确认站点";
          return;
        }
        documentToken = identity.documentToken;
      } catch {
        statusEl.textContent = "当前页面网址无效";
        return;
      }
      const fill = await api.runtime.sendMessage({
        type: "fill_credential",
        entryId: m.id,
        pageUrl: currentTab.url,
        userGesture: true,
        includeTotp,
      });
      if (fill && fill.ok && fill.data) {
        try {
          const active = await getActiveTab();
          if (!active || active.id !== currentTab.id || active.url !== currentTab.url) {
            statusEl.textContent = "当前页面已变化，已拒绝填充";
            return;
          }
          const applied = await api.tabs.sendMessage(currentTab.id, {
            type: "apply_fill",
            expectedOrigin,
            expectedURL: currentTab.url,
            documentToken,
            credential: fill.data,
          }, { frameId: 0 });
          if (!applied || !applied.ok) {
            statusEl.textContent = "页面来源已变化，已拒绝填充";
            return;
          }
          window.close();
        } catch {
          statusEl.textContent = "当前页面无法注入凭据，请刷新页面后重试";
        }
      } else {
        statusEl.textContent = "填充被拒绝：" + ((fill && fill.error) || "未知错误");
      }
    };
    row.appendChild(info);
    const addFillButton = (label, includeTotp) => {
      const btn = document.createElement("button");
      btn.className = "primary";
      btn.textContent = label;
      btn.onclick = () => requestFill(includeTotp);
      row.appendChild(btn);
    };
    addFillButton("填充", false);
    if (m.hasTotp) addFillButton("填充并带动态口令", true);
    matchesEl.appendChild(row);
  }
}

refresh();
