const storageKey = "family-access-demo-v2";
const pageNames = { devices: "在线设备", activity: "访问记录", apps: "应用分组" };
const devices = [
    { id: "study", name: "小朋友的电脑", type: "Windows · Wi-Fi", mac: "02:00:00:00:00:21", ip: "192.0.2.21", status: "在线", seen: "19:08" },
    { id: "tablet", name: "家用平板", type: "iPad · Wi-Fi", mac: "02:00:00:00:00:34", ip: "192.0.2.34", status: "在线", seen: "19:07" },
    { id: "laptop", name: "工作笔记本", type: "macOS · Wi-Fi", mac: "02:00:00:00:00:42", ip: "192.0.2.42", status: "在线", seen: "19:06" },
    { id: "tv", name: "客厅电视", type: "电视 · 网线", mac: "02:00:00:00:00:55", ip: "192.0.2.55", status: "近期出现", seen: "18:14" },
    { id: "console", name: "游戏主机", type: "主机 · 网线", mac: "02:00:00:00:00:63", ip: "192.0.2.63", status: "离线", seen: "昨天 20:35" },
];
const gameDomains = [
    "login.pixeltrail.example", "api.pixeltrail.example", "match.pixeltrail.example",
    "updates.pixeltrail.example", "cdn.pixeltrail.example", "voice.pixeltrail.example",
];
const clipDomains = ["login.clipbox.example", "api.clipbox.example", "media.clipbox.example"];
const observations = {
    study: [
        ...gameDomains, ...clipDomains, "class.learning.example", "media.learning.example",
        "shared.cdn.example",
    ],
    tablet: [...clipDomains, "lib.learning.example", "audio.learning.example"],
    laptop: ["docs.work.example", "voice.work.example"],
    tv: ["stream.living-room.example"],
    console: [...gameDomains],
};
const stages = { record: "仅记录", enforce: "执行规则" };
const sampleSchedule = { stage: "record", start: "18:30", end: "20:00", paused: false, mode: "default", rules: {} };
const initialState = {
    settings: { study: sampleSchedule },
    groups: [{ id: "pixeltrail", name: "像素探险", domains: gameDomains }],
};
const escapeText = value => String(value).replace(/[&<>"']/g, symbol => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
})[symbol]);
const view = document.querySelector("#view");
const notice = document.querySelector("#notice");
const page = { current: "devices", device: "study", filter: "all", group: "pixeltrail", time: "19:08" };
let state = loadState();
let noticeTimer;

function loadState() {
    try {
        const loaded = JSON.parse(localStorage.getItem(storageKey));
        if (loaded?.settings && Array.isArray(loaded.groups)) {
            for (const settings of Object.values(loaded.settings)) {
                if (settings.stage !== "enforce") settings.stage = "record";
            }
            return loaded;
        }
    } catch {
        // File previews can run with browser storage disabled.
    }
    return structuredClone(initialState);
}

function save() {
    try {
        localStorage.setItem(storageKey, JSON.stringify(state));
    } catch {
        // Interactive state remains available until the page closes.
    }
}

function status(label, tone = "", dot = false) {
    return `<span class="status" data-tone="${tone}">${dot ? '<span class="dot" aria-hidden="true"></span>' : ""}${escapeText(label)}</span>`;
}

function deviceStatus(settings) {
    if (!settings) return status("未纳管");
    if (settings.stage === "enforce" && settings.paused) return status("已暂停", "bad");
    return status(stages[settings.stage], "info");
}

function selectedDevice() {
    return devices.find(device => device.id === page.device);
}

function managedDevices() {
    return devices.filter(device => Object.hasOwn(state.settings, device.id));
}

function observationRows(deviceId) {
    if (!Object.hasOwn(state.settings, deviceId)) return [];
    return observations[deviceId].map((domain, position) => ({
        domain,
        last: `19:${String(10 - Math.floor(position / 2)).padStart(2, "0")}`,
        visits: 4 + (position * 7) % 36,
        upload: ((position + 2) * (deviceId === "study" ? 173 : 91)) * 1024,
        download: ((position + 1) ** 2 * (deviceId === "study" ? 1485 : 703)) * 1024,
    }));
}

const trafficFormat = new Intl.NumberFormat("zh-CN", { maximumFractionDigits: 1 });

function trafficValue(bytes) {
    const scale = bytes >= 1024 ** 2 ? 1024 ** 2 : 1024;
    const unit = scale === 1024 ? "KiB" : "MiB";
    return `<data class="traffic-value" value="${bytes}" title="${bytes} 字节">${trafficFormat.format(bytes / scale)} ${unit}</data>`;
}

function trafficSummary(rows) {
    const upload = rows.reduce((sum, row) => sum + row.upload, 0);
    const download = rows.reduce((sum, row) => sum + row.download, 0);
    return `<dl class="metrics traffic-metrics" aria-label="所选设备的流量汇总">
        <div class="metric" id="upload-total"><dt>设备上行（上传）</dt><dd>${trafficValue(upload)}</dd></div>
        <div class="metric" id="download-total"><dt>设备下行（下载）</dt><dd>${trafficValue(download)}</dd></div>
    </dl>`;
}

function isWithin(time, start, end) {
    return start < end ? time >= start && time < end : time >= start || time < end;
}

function domainResult(domain, deviceId) {
    const settings = state.settings[deviceId];
    if (!settings) return { text: "未纳管", tone: "" };
    if (settings.stage === "record") return { text: stages.record, tone: "info" };
    if (settings.paused) return { text: "已暂停", tone: "bad" };
    const matches = state.groups.filter(group => group.domains.includes(domain));
    if (matches.some(group => settings.rules[group.id] === "block")) {
        return { text: "整组拦截", tone: "bad" };
    }
    if (!isWithin(page.time, settings.start, settings.end)) {
        return { text: "时段外拦截", tone: "bad" };
    }
    if (settings.mode === "allowlist" && !matches.some(group => settings.rules[group.id] === "allow")) {
        return { text: "未列入白名单", tone: "bad" };
    }
    return { text: "允许", tone: "good" };
}

function heading(title, description) {
    return `<div class="page-heading"><h1>${title}</h1><p>${description}</p></div>`;
}

function devicePicker(label) {
    return `<label class="field">${label}<select id="scope-device" name="scope-device">
        ${managedDevices().map(device => `<option value="${device.id}" ${device.id === page.device ? "selected" : ""}>${escapeText(device.name)}</option>`).join("")}
    </select></label>`;
}

function metrics() {
    const values = [
        ["当前在线", devices.filter(device => device.status === "在线").length],
        ["已纳管设备", managedDevices().length],
        ["已建应用分组", state.groups.length],
    ];
    return `<dl class="metrics">${values.map(([label, value]) =>
        `<div class="metric"><dt>${label}</dt><dd>${value}</dd></div>`).join("")}</dl>`;
}

function devicePage() {
    const device = selectedDevice();
    const settings = state.settings[device.id];
    const listing = devices.filter(item => {
        if (page.filter === "online") return item.status === "在线";
        if (page.filter === "managed") return Object.hasOwn(state.settings, item.id);
        return true;
    });
    return `${heading("在线设备", "选择要纳管的设备，按需切换仅记录和执行规则。")}
        ${metrics()}
        <div class="columns">
            <section class="card" aria-labelledby="device-list-heading">
                <header class="card-head"><h2 id="device-list-heading">设备列表</h2>
                    <label class="inline"><span class="muted">显示</span>
                        <select class="control" id="device-filter">
                            ${[["all","全部"],["online","当前在线"],["managed","已纳管"]].map(([key,title]) =>
                                `<option value="${key}" ${page.filter === key ? "selected" : ""}>${title}</option>`).join("")}
                        </select>
                    </label>
                </header>
                ${listing.length ? `<div class="table-wrap"><table>
                    <thead><tr><th scope="col">设备</th><th scope="col">在线状态</th><th scope="col">纳管状态</th></tr></thead>
                    <tbody>${listing.map(item => `<tr class="${item.id === device.id ? "selected-row" : ""}">
                        <td><button class="text-btn" type="button" data-device="${item.id}" aria-pressed="${item.id === device.id}">${escapeText(item.name)}</button>
                            <small class="row-sub">${escapeText(item.type)} · ${item.ip}</small></td>
                        <td>${status(item.status, item.status === "在线" ? "good" : "", true)}
                            <small class="row-sub">${item.seen}</small></td>
                        <td>${deviceStatus(state.settings[item.id])}</td>
                    </tr>`).join("")}</tbody></table></div>` : '<p class="empty">这里还没有设备。</p>'}
            </section>
            <section class="card" aria-labelledby="device-title">
                <header class="card-head"><h2 id="device-title">${escapeText(device.name)}</h2>
                    ${deviceStatus(settings)}
                </header>
                <div class="card-body">
                    <dl class="summary-list">
                        <div><dt>IPv4</dt><dd><code>${device.ip}</code></dd></div>
                        <div><dt>MAC</dt><dd><code>${device.mac}</code></dd></div>
                        <div><dt>最近活动</dt><dd>${device.seen}</dd></div>
                    </dl>
                    ${settings ? `
                        <hr class="divider">
                        <h3 id="management-mode">纳管模式</h3>
                        <div class="stage-options" role="group" aria-labelledby="management-mode">
                            ${Object.entries(stages).map(([key, label]) => `<button class="btn" type="button" data-stage="${key}" aria-pressed="${settings.stage === key}">${label}</button>`).join("")}
                        </div>
                        <p class="callout">${settings.stage === "record"
                            ? "记录访问和上下行流量。时段、应用限制和暂停状态在执行规则时生效。"
                            : "继续记录访问和上下行流量，同时应用上网时段和应用限制。"}</p>
                        <hr class="divider">
                        <form id="schedule-form" class="stack">
                            <h3>上网时段</h3>
                            <div class="two-fields">
                                <label class="field">每天开始<input type="time" name="start" value="${settings.start}" required></label>
                                <label class="field">每天结束<input type="time" name="end" value="${settings.end}" required></label>
                            </div>
                            <label class="field">时段内的默认规则<select name="mode">
                                <option value="default" ${settings.mode !== "allowlist" ? "selected" : ""}>允许上网，拦截指定 App</option>
                                <option value="allowlist" ${settings.mode === "allowlist" ? "selected" : ""}>只允许已放行的 App</option>
                            </select></label>
                            <small>${settings.stage === "record"
                                ? "可预先保存时段和限制。"
                                : "时段外互联网访问暂停，局域网保持可用。"}</small>
                            <div class="inline"><button class="btn primary" type="submit">保存时段</button>
                                ${settings.stage === "enforce" ? `<button class="btn" type="button" data-action="pause">${settings.paused ? "恢复上网" : "暂停上网"}</button>` : ""}</div>
                        </form>
                        <hr class="divider">
                        <div class="inline row-between"><button class="text-btn" type="button" data-go="activity">查看访问记录 →</button>
                            <button class="btn danger" type="button" data-action="unmanage">解除纳管</button></div>` : `
                        <p class="callout">纳管后从仅记录开始。可在设备设置里启用规则。</p>
                        <button class="btn primary" type="button" data-action="manage">开始记录</button>`}
                </div>
            </section>
        </div>`;
}

function activityPage() {
    if (!managedDevices().length) return emptyManaged("访问记录", "从在线设备页选中一台设备，开始记录后可查看访问和流量。");
    const rows = observationRows(page.device);
    return `${heading("访问记录", "查看所选设备的访问行为和上下行流量，勾选属于同一应用的域名。")}
        ${trafficSummary(rows)}
        <form id="group-form" class="columns activity-columns">
            <section class="card">
                <header class="card-head"><h2>已观察到的域名</h2>${devicePicker("设备")}</header>
                <div class="table-wrap"><table>
                    <thead><tr><th scope="col">归组</th><th scope="col">域名</th><th scope="col">最近</th><th scope="col">上行</th><th scope="col">下行</th><th scope="col">当前模式</th></tr></thead>
                    <tbody>${rows.map(row => {
                        const memberships = state.groups.filter(group => group.domains.includes(row.domain)).map(group => group.name);
                        const result = domainResult(row.domain, page.device);
                        return `<tr>
                            <td><input type="checkbox" name="domains" value="${row.domain}" aria-label="选择 ${row.domain}"></td>
                            <td><code>${row.domain}</code><small class="row-sub">${escapeText(memberships.join("、") || "未归组")} · ${row.visits} 次观察</small></td>
                            <td>${row.last}</td><td>${trafficValue(row.upload)}</td><td>${trafficValue(row.download)}</td>
                            <td>${status(result.text, result.tone)}</td></tr>`;
                    }).join("")}</tbody>
                </table></div>
            </section>
            <section class="card">
                <header class="card-head"><h2>归入应用分组</h2></header>
                <div class="card-body">
                    <label class="field">目标分组<select name="group" id="group-target">
                        <option value="">新建应用分组</option>
                        ${state.groups.map(group => `<option value="${group.id}">${escapeText(group.name)}</option>`).join("")}
                    </select></label>
                    <label class="field" id="group-name-field">应用名称<input name="name" type="text" maxlength="42" placeholder="例如 短视频" required></label>
                    <p class="callout">按准确域名归组，保存后可用一条策略限制整组服务。共享 CDN 先核对归属。</p>
                    <div class="inline"><button class="btn primary" type="submit">保存分组</button><small id="selected-count">已选 0 个域名</small></div>
                    <p class="muted">访问次数和流量使用模拟数据。HTTPS 记录以域名为主。</p>
                </div>
            </section>
        </form>`;
}

function emptyManaged(title, description) {
    return `${heading(title, description)}<div class="card card-body">
        <button type="button" class="btn primary" data-go="devices">返回设备列表</button>
    </div>`;
}

function appPage() {
    const group = state.groups.find(item => item.id === page.group) ?? state.groups[0];
    const settings = state.settings[page.device];
    const rule = group && settings ? settings.rules[group.id] ?? "inherit" : "inherit";
    return `${heading("应用分组", "用一个规则允许或限制同一 App 的所有已归组服务。")}
        <div class="columns">
            <div>
                <section class="card">
                    <header class="card-head"><h2>应用</h2><button class="text-btn" type="button" data-go="activity">从记录归组 →</button></header>
                    <div class="card-body stack">${state.groups.map(item => `
                        <button class="btn group-choice" type="button" data-group="${item.id}" aria-pressed="${item.id === group?.id}">
                            ${escapeText(item.name)} <small>${item.domains.length} 个域名</small>
                        </button>`).join("")}</div>
                </section>
                ${settings && group ? `<section class="card">
                    <header class="card-head"><h2>设备限制</h2></header>
                    <div class="card-body">
                        ${devicePicker("应用到设备")}
                        ${settings.stage === "record" ? '<p class="callout">当前仅记录。可先保存应用规则，在设备页切换到执行规则后生效。</p>' : ""}
                        <form id="rule-form" class="stack">
                            <div class="rule-grid">
                                <label class="rule-option"><input type="radio" name="rule" value="inherit" ${rule === "inherit" ? "checked" : ""}><span>跟随默认规则<small>使用设备设置</small></span></label>
                                <label class="rule-option"><input type="radio" name="rule" value="allow" ${rule === "allow" ? "checked" : ""}><span>时段内允许<small>加入设备白名单</small></span></label>
                                <label class="rule-option"><input type="radio" name="rule" value="block" ${rule === "block" ? "checked" : ""}><span>一直禁止<small>时段内也拦截整组</small></span></label>
                            </div>
                            <div class="inline"><button class="btn primary" type="submit">保存应用限制</button>
                                ${status({ block: "一直禁止", allow: "时段内允许", inherit: "跟随默认规则" }[rule], rule === "block" ? "bad" : "info")}</div>
                        </form>
                    </div>
                </section>` : '<p class="empty">先选择一台受管设备，再配置应用限制。</p>'}
            </div>
            ${group ? `<section class="card">
                <header class="card-head"><h2>${escapeText(group.name)} · 策略预览</h2><span class="muted">${group.domains.length} 个域名</span></header>
                <div class="card-body">
                    <label class="field">模拟时间<input id="preview-time" type="time" value="${page.time}" required></label>
                    <ul class="domain-list">${group.domains.map(domain => {
                        const result = domainResult(domain, page.device);
                        return `<li class="inline row-between"><code>${escapeText(domain)}</code>${status(result.text, result.tone)}</li>`;
                    }).join("")}</ul>
                    <p class="callout">后来发现的新域名可从访问记录加入此分组，加入后套用同一策略。</p>
                </div>
            </section>` : ""}
        </div>`;
}

function render() {
    const managed = managedDevices();
    if (page.current !== "devices" && managed.length && !state.settings[page.device]) {
        page.device = managed[0].id;
    }
    for (const button of document.querySelectorAll("[data-page]")) {
        if (button.dataset.page === page.current) button.setAttribute("aria-current", "page");
        else button.removeAttribute("aria-current");
    }
    document.querySelector("#breadcrumb").textContent = `/ ${pageNames[page.current]}`;
    view.innerHTML = { devices: devicePage, activity: activityPage, apps: appPage }[page.current]();
}

function flash(message) {
    clearTimeout(noticeTimer);
    notice.textContent = message;
    notice.hidden = false;
    noticeTimer = setTimeout(() => { notice.hidden = true; }, 3000);
}

function setPage(next) {
    page.current = next;
    render();
    window.scrollTo(0, 0);
}

document.addEventListener("click", event => {
    const button = event.target.closest("button");
    if (!button) return;
    const { page: nav, go, device, group, stage, action } = button.dataset;
    if (nav || go) {
        setPage(nav || go);
    } else if (device) {
        page.device = device;
        render();
    } else if (group) {
        page.group = group;
        render();
    } else if (stage) {
        state.settings[page.device].stage = stage;
        save();
        render();
        view.querySelector(`[data-stage="${stage}"]`).focus();
        flash(`已切换为${stages[stage]}`);
    } else if (action) {
        if (action === "manage") {
            state.settings[page.device] = structuredClone(sampleSchedule);
            flash("已纳管 · 仅记录");
        } else if (action === "unmanage") {
            delete state.settings[page.device];
            flash("已解除该设备的纳管");
        } else if (action === "pause") {
            const settings = state.settings[page.device];
            settings.paused = !settings.paused;
            flash(settings.paused ? "已暂停上网" : "已恢复时段策略");
        }
        save();
        render();
    }
});

view.addEventListener("change", event => {
    const input = event.target;
    if (input.id === "device-filter") {
        page.filter = input.value;
        render();
    } else if (input.id === "scope-device") {
        page.device = input.value;
        render();
    } else if (input.id === "preview-time" && input.value) {
        page.time = input.value;
        render();
    } else if (input.id === "group-target") {
        const field = document.querySelector("#group-name-field");
        field.hidden = Boolean(input.value);
        field.querySelector("input").required = !input.value;
    } else if (input.name === "domains") {
        const count = input.form.querySelectorAll('input[name="domains"]:checked').length;
        document.querySelector("#selected-count").textContent = `已选 ${count} 个域名`;
    }
});

view.addEventListener("submit", event => {
    event.preventDefault();
    const form = event.target;
    const values = new FormData(form);
    if (form.id === "schedule-form") {
        const start = values.get("start");
        const end = values.get("end");
        if (start === end) {
            flash("开始和结束时间需要不同");
            return;
        }
        Object.assign(state.settings[page.device], { start, end, mode: values.get("mode") });
        flash(state.settings[page.device].stage === "record" ? "已保存时段，待执行" : "已保存上网时段");
    } else if (form.id === "group-form") {
        const allowed = new Set(observationRows(page.device).map(row => row.domain));
        const domains = values.getAll("domains").filter(domain => allowed.has(domain));
        if (!domains.length) {
            flash("请先选择至少一个域名");
            return;
        }
        let group = state.groups.find(item => item.id === values.get("group"));
        if (!group) {
            const name = values.get("name").trim();
            if (!name || state.groups.some(item => item.name.toLowerCase() === name.toLowerCase())) {
                flash(name ? "已有同名应用分组" : "请输入应用名称");
                return;
            }
            group = { id: `custom-${Date.now()}-${state.groups.length}`, name, domains: [] };
            state.groups.push(group);
        }
        group.domains = [...new Set([...group.domains, ...domains])];
        page.group = group.id;
        flash(`已保存 · ${group.domains.length} 个域名`);
        save();
        setPage("apps");
        return;
    } else if (form.id === "rule-form") {
        const settings = state.settings[page.device];
        settings.rules[page.group] = values.get("rule");
        flash(settings.stage === "record" ? "已保存应用规则，待执行" : "已保存应用限制 · 浏览器演示");
    }
    save();
    render();
});

render();
