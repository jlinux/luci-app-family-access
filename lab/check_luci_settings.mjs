import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { runInNewContext } from "node:vm";

const source = await readFile(new URL(
    "../native/luci/htdocs/luci-static/resources/view/family-access/overview.js",
    import.meta.url
), "utf8");
const calls = [];
let targetResponse;
let sourceResponse;
let mappingResponse;
let subscriptionResponse;
let modal;
let downloaded;
let exportPages = [];
const urls = new Map();
const preferences = new Map();
function element(tag, attrs, children) {
    if (attrs == null || typeof attrs !== "object" || Array.isArray(attrs) || attrs.tag) {
        children = attrs;
        attrs = {};
    }
    return {
        tag, attrs, children: [children].flat(Infinity).filter(child => child != null), value: attrs.value ?? "", checked: attrs.checked != null,
        textContent: "", hidden: attrs.hidden != null,
        appendChild(child) { this.children.push(child); },
        replaceChildren(...children) { this.children = children; },
        click() { downloaded = { filename: this.attrs.download, blob: urls.get(this.attrs.href) }; },
        remove() {},
        addEventListener(type, listener) { this[type] = listener; },
        querySelector(selector) {
            if (selector === ".fa-managed-filter input")
                return find(find(this, node => node.attrs.class === "fa-managed-filter"), node => node.tag === "input");
            return find(this, node => node.tag === selector);
        },
        focus() { this.focused = true; },
    };
}
const view = runInNewContext("(() => {" + source + "\n})()", {
    E: element,
    Blob,
    URLSearchParams,
    URL: {
        createObjectURL(blob) {
            const url = "blob:fixture";
            urls.set(url, blob);
            return url;
        },
        revokeObjectURL(url) { urls.delete(url); },
    },
    document: { body: { appendChild() {} } },
    setTimeout: callback => callback(),
    L: { url: (...parts) => "/" + parts.join("/") },
    location: { pathname: "/family-access", search: "" },
    localStorage: { setItem(key, value) { preferences.set(key, value); } },
    view: { extend: spec => spec },
    rpc: {
        declare({ method }) {
            return (...args) => {
                calls.push([method, ...args]);
                if (method === "observed_sources" && sourceResponse)
                    return Promise.resolve(sourceResponse);
                if (method === "category_preview")
                    return Promise.resolve({ ok: true, revision: "fixture-revision", name: "视频", domain: args[8] ? "sjxydc.com" : args[4], affected: [{ name: "fixture", list: "deny", mode: "enforce" }] });
                if (method === "targets" && targetResponse)
                    return Promise.resolve(targetResponse);
                if (method === "mappings" && mappingResponse)
                    return Promise.resolve(mappingResponse);
                if (method === "mapping_export")
                    return Promise.resolve(exportPages.shift());
                if (method === "subscriptions" && subscriptionResponse)
                    return Promise.resolve(subscriptionResponse);
                return Promise.resolve({ ok: true, state: {}, policies: [], usage: [] });
            };
        },
    },
    ui: {
        showModal(title, children) { modal = element("dialog", { title }, children); },
        hideModal() { modal = undefined; },
        addNotification(...args) { throw Error(String(args)); },
    },
});
view.refresh = async () => {};
function find(node, predicate) {
    if (node && typeof node === "object") {
        if (predicate(node)) return node;
        for (const child of node.children) {
            const hit = find(child, predicate);
            if (hit) return hit;
        }
    }
}
const existing = {
    id: "02:00:00:00:00:01", name: "fixture", mode: "enforce", paused: true,
    windows: [{ days: [1, 5], start: "18:30", end: "20:00" }],
};
const submit = form => form.attrs.submit({ preventDefault() {} });
for (const policy of [existing, { ...existing, mode: "record", paused: false }]) {
    const form = view.settingsForm(policy, { can_enforce: false }, true, () => {});
    const mode = find(form, node => node.tag === "select");
    assert.equal(mode.value, policy.mode === "record" ? "record" : "pause");
    const enforcement = mode.children.filter(node => node.attrs.value !== "record");
    assert(enforcement.every(node => node.attrs.disabled === (policy.mode === "record" ? "" : null)));
    await submit(form);
    const [method, input] = calls.pop();
    assert.equal(method, "change");
    const saved = JSON.parse(input);
    assert.equal(saved.mode, policy.mode);
    assert.equal(saved.paused, policy.paused);
    assert.deepEqual(saved.windows, existing.windows);
}

const form = view.settingsForm({ ...existing, mode: "record", paused: false, windows: [] }, { can_enforce: true }, true, () => {});
const mode = find(form, node => node.tag === "select");
mode.value = "schedule";
mode.change();
await submit(form);
const error = find(form, node => node.attrs.role === "alert");
assert.equal(error.textContent, "请先添加一个允许时段。");
assert.equal(calls.length, 0);
const add = find(form, node => node.tag === "button" && node.children.includes("添加允许时段"));
assert(add.focused);
add.attrs.click();
await submit(form);
assert.match(error.textContent, /需要不同的开始、结束时间和至少一天/);
assert.equal(calls.length, 0);
const times = find(form, node => node.attrs.class === "fa-times");
times.children[0].children[1].value = "18:30";
times.children[1].children[1].value = "20:00";
await submit(form);
const stored = JSON.parse(calls.pop()[1]);
assert.equal(stored.mode, "enforce");
assert.equal(stored.paused, false);
assert.deepEqual(stored.windows, [{ days: [0,1,2,3,4,5,6], start:"18:30", end:"20:00", action:"open" }]);
console.log("LuCI mode preservation, retained schedules, inline validation and scheduling passed");

const names = ["online-managed", "online-unmanaged", "offline-managed"];
const [online, other, offline] = ["02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03"];
const overview = {
    ok: true,
    state: { devices: [{id: other, name: names[1], online: true}, {id: online, name: names[0], online: true}] },
    policies: [{id: online, name: names[0], mode: "record", note: "测试设备 <笔记本>"}, {id: offline, name: names[2], mode: "record"}],
};
view.panel = element("div");
view.show(overview);
const hasName = name => Boolean(find(view.panel, node => node.tag === "td" && node.children.includes(name)));
assert(names.every(hasName));
const deviceRows = find(view.panel, node => node.tag === "tbody").children;
assert.deepEqual(Array.from(deviceRows, row => row.children[0].children[0]), [names[0], names[2], names[1]]);
assert.equal(deviceRows[0].children[1].children[0], "测试设备 <笔记本>");
assert.equal(deviceRows[1].children[1].children[0], "—");
assert(find(view.panel, node => node.tag === "th" && node.children.includes("备注")));
const filter = view.panel.querySelector(".fa-managed-filter input");
filter.checked = true;
filter.change();
assert(hasName(names[0]) && !hasName(names[1]) && hasName(names[2]));
assert(view.panel.querySelector(".fa-managed-filter input").focused);
assert.equal(preferences.get("family-access:managed-only"), "1");
console.log("Managed rows come first, including offline devices, with optional notes");
const noteForm = view.settingsForm(overview.policies[0], { can_enforce: true }, true, () => {});
const note = find(noteForm, node => node.attrs.name === "device-note");
assert.equal(note.value, "测试设备 <笔记本>");
note.value = "  更新备注  ";
await submit(noteForm);
assert.equal(JSON.parse(calls.pop()[1]).note, "更新备注");
note.value = "";
await submit(noteForm);
assert.equal(JSON.parse(calls.pop()[1]).note, "");
console.log("Device note is editable and can be cleared");

targetResponse = {
    ok: true, total: 2, page_size: 50, apps: [],
    rows: [
        { address: "198.51.100.80", dns: ["alpha.example", "video.example"], inferred: true, upload: 10, download: 20 },
        { address: "203.0.113.80", domain: "matched.example", upload: 30, download: 40 }
    ],
    coverage: {
        matched: { upload: 30, download: 40 },
        candidate: { upload: 10, download: 20 },
        unknown: { upload: 0, download: 0 }
    }
};
view.overview = { ...overview, state: { ...overview.state, updated: "2026-11-30T18:30:00+08:00" } };
await view.showDevice(online);
const dns = find(view.panel, node => node.tag === "tr" &&
    node.children.some(cell => cell.children?.includes("alpha.example、video.example")));
assert(dns);
assert(find(dns, node => node.children.includes("DNS · 多个候选")));
assert(!find(dns, node => node.tag === "button"));
assert(find(view.panel, node => node.tag === "button" && node.children.includes("归组")));
assert(find(view.panel, node => node.tag === "li" && node.children[0].includes("候选 25.0%")));
console.log("LuCI displays DNS candidates, restricts application grouping, and reports bytes by attribution class");

targetResponse = {
    ok: true, total: 1, page_size: 50, apps: [],
    rows: [{address: "203.0.113.10", upload: 10, download: 20, last_access: 1796020200, app_hint: "GeoIP CN", categories: ["视频", "游戏及平台"], history_total: 1,
        history: [{domain: "archived.example", last_seen: "2026-10-01", sources: 1}]}]
};
await view.showDevice(online);
assert(find(view.panel, node => node.tag === "th" && node.children.includes("最后访问")));
assert(find(view.panel, node => node.tag === "td" && node.children.includes(new Date(1796020200000).toLocaleString())));
assert(find(view.panel, node => node.tag === "td" && node.children.includes("archived.example")));
assert(find(view.panel, node => node.tag === "small" && node.children.includes("历史域名候选")));
assert(find(view.panel, node => node.tag === "small" && node.children.includes("IP 地区")));
assert(find(view.panel, node => node.tag === "td" && node.children.includes("视频、游戏及平台")));
assert(find(view.panel, node => node.tag === "small" && node.children.includes("分类候选")));
assert(!find(view.panel, node => node.tag === "button" && node.children.includes("归组")));
console.log("LuCI labels historical domain candidates and GeoIP regions separately");

const targetDetails = targetResponse;
const groupCoverage = { matched: { upload: 0, download: 0 }, candidate: { upload: 0, download: 0 }, unknown: { upload: 10, download: 20 } };
const targetGroup = { key: "ip:203.0.113.10", name: "203.0.113.10", address_count: 1, upload: 10, download: 20, coverage: groupCoverage };
targetResponse = { ok: true, total: 1, page_size: 50, apps: [], rows: [], groups: [targetGroup], coverage: groupCoverage };
await view.showDevice(online);
assert.equal(calls.at(-1)[5], true);
const openTarget = find(view.panel, node => node.tag === "button" && node.children.includes("203.0.113.10"));
targetResponse = targetDetails;
await openTarget.attrs.click();
assert.deepEqual(calls.at(-1).slice(5), [false, targetGroup.key]);
assert(find(view.panel, node => node.tag === "td" && node.children.includes("archived.example")));
targetResponse = { ok: true, total: 1, page_size: 50, apps: [], rows: [], groups: [targetGroup], coverage: groupCoverage };
await find(view.panel, node => node.tag === "button" && node.children.includes("返回汇总")).attrs.click();
assert.equal(calls.at(-1)[5], true);
assert(find(view.panel, node => node.tag === "button" && node.children.includes("203.0.113.10")));
console.log("LuCI opens the paginated records from the target group and returns to the summary");

mappingResponse = {
    ok: true, total: 1, page_size: 50,
    rows: [{ address: "198.51.100.80", domain: "archived.example", last_seen: "2026-10-01", sources: 3 }]
};
view.show(overview);
assert(find(view.panel, node => node.tag === "a" && node.attrs.href === "#view=mappings"));
await view.showMappings();
assert.deepEqual(calls.at(-1), ["mappings", 0, ""]);
assert(find(view.panel, node => node.tag === "a" && node.children.includes("← 设备列表")));
for (const text of ["archived.example", "2026-10-01", "连接匹配、DNS 应答"])
    assert(find(view.panel, node => node.tag === "td" && node.children.includes(text)));
console.log("LuCI historical mappings show old domain, address, date and sources");

exportPages = [
    { ok: true, rows: mappingResponse.rows, next: "cursor" },
    { ok: true, rows: [{ ...mappingResponse.rows[0], domain: "other.example" }], next: "" }
];
await find(view.panel, node => node.tag === "button" && node.children.includes("导出 JSON")).attrs.click();
assert.deepEqual(calls.slice(-2), [["mapping_export", ""], ["mapping_export", "cursor"]]);
assert.equal(downloaded.filename, "family-access-domain-mappings.json");
assert.deepEqual(JSON.parse(await downloaded.blob.text()).map(row => row.domain), ["archived.example", "other.example"]);
find(view.panel, node => node.tag === "button" && node.children.includes("清空映射")).attrs.click();
assert.equal(modal.attrs.title, "清空历史域名映射");
await find(modal, node => node.tag === "button" && node.children.includes("确认清空")).attrs.click();
assert.equal(calls.at(-2)[0], "mapping_clear");
assert.equal(modal, undefined);
view.showCategorySetup();
assert(find(modal, node => node.tag === 'textarea' && node.children.some(text => text.includes('/usr/libexec/family-access-openclash'))));
assert(find(modal, node => node.tag === "p" && node.children.some(text => text.includes("大陆 IPv4"))));
assert(find(modal, node => node.tag === "p" && node.children.some(text => text.includes("消息推送"))));
console.log("LuCI exports all mapping pages, confirms clearing and explains category rule coverage");

subscriptionResponse = {
    ok: true, enabled: true, source: "https://github.com/MetaCubeX/meta-rules-dat",
    version: { groups: 812, domains: 100000, ips: 900000 }, sync: { error: "连接或下载超时" },
    rows: [
        { id: "telegram", name: "Telegram", domains: 21, ips: 12 },
        { id: "google-play", name: "google-play", categories: ["应用商店"], domains: 42, ips: 0 }
    ], page_size: 50, total: 2
};
view.show(overview);
assert(find(view.panel, node => node.tag === "a" && node.attrs.href === "#view=subscriptions"));
await view.showSubscriptions();
const telegramRow = find(view.panel, node => node.tag === "tr" && node.children[0]?.children.includes("Telegram · telegram"));
const playRow = find(view.panel, node => node.tag === "tr" && node.children[0]?.children.includes("google-play"));
assert(find(view.panel, node => node.tag === "th" && node.children.includes("分类")));
assert.equal(telegramRow.children[1].children[0], "—");
assert.equal(playRow.children[1].children[0], "应用商店");
assert(find(view.panel, node => node.tag === "p" && node.children.includes("连接或下载超时")));
const sync = find(view.panel, node => node.tag === "button" && node.children.includes("立即同步"));
await sync.attrs.click({currentTarget: sync});
assert(calls.some(call => call[0] === "subscription_change" && call[1] === "catalog" && call[2] === "sync"));
console.log("LuCI shows the complete catalog and queues manual synchronization");

view.overview = { ...overview, categories: [{ id: "video", name: "视频" }, { id: "education", name: "教育" }] };
const categoryForm = view.settingsForm({ ...existing, mode: "record", categories: {
    allow: ["education"], deny: [], addresses: ["192.0.2.15"]
}}, { can_enforce: true }, true, () => {});
assert(find(categoryForm, node => node.tag === "a" && node.attrs.href === "/admin/network/dhcp"));
assert(find(categoryForm, node => node.tag === "p" && node.children.some(text => typeof text === "string" && text.includes("静态租约"))));
const video = find(categoryForm, node => node.attrs.name === "category-video");
video.value = "deny";
await submit(categoryForm);
const [categoryMethod, categoryInput] = calls.pop();
assert.equal(categoryMethod, "change");
assert.deepEqual(JSON.parse(categoryInput).categories, {
    allow: ["education"], deny: ["video"], addresses: ["192.0.2.15"]
});
console.log("Device settings preserve the category allowlist and save a separate denylist");

view.overview.schedule_migration = { [existing.id]: [
    { ...existing.windows[0], action: "allow", allow: ["education"], deny: ["video"] }
] };
view.overview.revision = "migration-fixture";
const migrationForm = view.settingsForm({ ...existing, paused: false, categories: {
    allow: ["education"], addresses: ["192.0.2.15"]
}}, { can_enforce: true }, true, () => {});
const previewMigration = find(migrationForm, node => node.tag === "button" && node.children.includes("预览迁移到时段规则"));
const priorCalls = calls.length;
previewMigration.attrs.click({ currentTarget: previewMigration });
assert.equal(calls.length, priorCalls);
assert.equal(find(migrationForm, node => node.attrs["aria-label"] === "时段上网方式").value, "allow");
await submit(migrationForm);
const [, migratedInput, , migrationRevision] = calls.pop();
const migrated = JSON.parse(migratedInput);
assert.deepEqual(migrated.windows, view.overview.schedule_migration[existing.id]);
assert.deepEqual(migrated.category_addresses, ["192.0.2.15"]);
assert.equal(migrated.categories, undefined);
assert.equal(migrationRevision, "migration-fixture");
console.log("LuCI previews legacy schedules and saves categories inside each device window");

sourceResponse = {
    ok: true, total: 2, page_size: 50,
    rows: [{ name: "sjxydc.com", domains: ["4b19a02d-9.sjxydc.com"], site_domains: {"4b19a02d-9.sjxydc.com":"sjxydc.com"}, connections: 2, download: 50, uncovered: 50, first: 1796020100, last: 1796020200 },
        { name: "fqnovelvod.com", candidates: ["v13-reading-video.fqnovelvod.com"], connections: 1, download: 50, uncovered: 50, first: 1796020100, last: 1796020200 }],
    history_matches: [{ matched_domain: "v13-reading-video.fqnovelvod.com", evidence: "dns", address: "192.0.2.30", download: 50 }],
};
view.overview = { ...overview, revision: "shared-fixture", shared_category_deny: ["video"],
    categories: [{ id: "video", name: "视频" }, { id: "games", name: "游戏及平台" }],
    state: { ...overview.state, updated: "2026-11-30T18:30:00+08:00" } };
view.showDevice(online, "2026-11-30", "sources");
await new Promise(resolve => setImmediate(resolve));
assert(find(view.panel, node => node.tag === "a" && node.attrs["aria-current"] === "page" && node.children.includes("放行来源")));
const media = find(view.panel, node => node.tag === "details" && find(node, el => el.tag === "summary" && el.children.includes("sjxydc.com")));
const candidate = find(view.panel, node => node.tag === "details" && find(node, el => el.tag === "summary" && el.children.includes("fqnovelvod.com")));
assert(candidate && !find(candidate, node => node.tag === "button" && node.children.includes("加入分类")));
assert(find(view.panel, node => node.tag === "li" && node.children.some(text => typeof text === "string" && text.includes("v13-reading-video.fqnovelvod.com · DNS 候选"))));
find(media, node => node.tag === "button" && node.children.includes("加入分类")).attrs.click();
const sourceCategory = find(modal, node => node.attrs["aria-label"] === "分类");
assert(find(sourceCategory, node => node.tag === "option" && node.children.includes("视频 · 共享黑名单")));
sourceCategory.value = "video";
assert(!find(modal, node => node.tag === "label" && node.children.includes("设备固定 IP ")));
const scope = find(modal, node => node.attrs["aria-label"] === "域名范围");
assert(find(scope, node => node.tag === "option" && node.children.includes("仅 4b19a02d-9.sjxydc.com")));
assert(find(scope, node => node.tag === "option" && node.children.includes("sjxydc.com 及其子域名")));
assert.equal(scope.value, "suffix");
await find(modal, node => node.tag === "button" && node.children.includes("预览影响")).attrs.click();
assert(find(modal, node => node.tag === "li" && node.children.includes("fixture · 黑名单 · 允许时段内执行")));
assert(find(modal, node => node.tag === "p" && node.children.includes("sjxydc.com 及其子域名 · 视频")));
const confirm = find(modal, node => node.tag === "button" && node.children.includes("确认保存"));
await confirm.attrs.click({ currentTarget: confirm });
assert.equal(calls.at(-1)[0], "category_edit");
assert.equal(calls.at(-1).at(-1), "fixture-revision");
assert.equal(calls.at(-1)[9], true);
assert.deepEqual(calls.at(-1).slice(6,8), ["",""]);
console.log("LuCI source tab groups by site, defaults to the site rule and preserves candidate evidence");


view.overview.local_categories = { video: { domains: ["media.example"], domain_suffixes: ["sjxydc.com"] } };
view.showDevice(online, "2026-11-30", "category-domains");
assert(find(view.panel, node => node.tag === "a" && node.children.includes("分类域名") && node.attrs["aria-current"] === "page"));
assert(find(view.panel, node => node.tag === "td" && node.children.includes("含子域名")));
find(view.panel, node => node.tag === "button" && node.children.includes("添加域名")).attrs.click();
assert.equal(modal.attrs.title, "添加分类域名");
find(modal, node => node.attrs["aria-label"] === "域名").value = "manually-added.example";
await find(modal, node => node.tag === "button" && node.children.includes("预览影响")).attrs.click();
assert.equal(calls.at(-1)[0], "category_preview");
assert.equal(calls.at(-1)[10], true);
find(view.panel, node => node.tag === "button" && node.children.includes("编辑")).attrs.click();
assert.equal(find(modal, node => node.attrs["aria-label"] === "域名").value, "media.example");
await find(modal, node => node.tag === "button" && node.children.includes("预览影响")).attrs.click();
assert.deepEqual(calls.at(-1).slice(10,14), [true,"video","media.example",false]);
console.log("LuCI category domains tab supports manual add and editing the original domain and category");

find(view.panel, node => node.tag === "button" && node.children.includes("设置共享黑名单")).attrs.click();
const sharedVideo = find(find(modal, node => node.tag === "label" && node.children.includes("视频")), node => node.tag === "input");
const sharedGames = find(find(modal, node => node.tag === "label" && node.children.includes("游戏及平台")), node => node.tag === "input");
assert.equal(sharedVideo.checked, true);
assert.equal(sharedGames.checked, false);
sharedVideo.checked = false;
sharedGames.checked = true;
const saveShared = find(modal, node => node.tag === "button" && node.children.includes("保存共享黑名单"));
await saveShared.attrs.click({ currentTarget: saveShared });
assert.deepEqual(calls.at(-1), ["shared_category_deny_change", '["games"]', "shared-fixture"]);
console.log("LuCI saves an explicit, revision-bound selection for the shared blacklist");
