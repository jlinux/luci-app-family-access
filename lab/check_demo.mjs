import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { startPreview } from "./preview_server.mjs";
import { setTimeout as sleep } from "node:timers/promises";

const chromium = process.argv[2];
const screenshotDir = process.argv[3];
const existingOrigin = process.argv[4];
assert(chromium && screenshotDir, "Usage: node lab/check_demo.mjs CHROMIUM SCREENSHOT_DIR [ORIGIN]");
const preview = existingOrigin ? null : await startPreview(0);
const origin = existingOrigin || preview.origin;
const url = new URL("/demo.html", origin).href;
const browser = spawn(chromium, ["--no-sandbox", "--no-proxy-server", "--remote-debugging-pipe"], {
    stdio: ["ignore", "ignore", "inherit", "pipe", "pipe"],
});
const pending = new Map();
let buffer = "";
let id = 0;
browser.stdio[4].setEncoding("utf8");
browser.stdio[4].on("data", chunk => {
    buffer += chunk;
    let separator;
    while ((separator = buffer.indexOf("\0")) >= 0) {
        const message = JSON.parse(buffer.slice(0, separator));
        buffer = buffer.slice(separator + 1);
        const callback = pending.get(message.id);
        if (callback) {
            pending.delete(message.id);
            callback(message);
        }
    }
});

function command(method, params = {}, sessionId) {
    return new Promise((resolve, reject) => {
        const next = ++id;
        const timer = setTimeout(() => {
            pending.delete(next);
            reject(new Error(`Timed out: ${method}`));
        }, 8000);
        pending.set(next, message => {
            clearTimeout(timer);
            if (message.error) reject(new Error(message.error.message));
            else resolve(message.result);
        });
        browser.stdio[3].write(JSON.stringify({ id: next, method, params, sessionId }) + "\0");
    });
}

try {
    const response = await fetch(url);
    assert.equal(response.status, 200);
    await response.arrayBuffer();
    const design = await fetch(new URL("/index.html", origin));
    assert.equal(design.status, 200);
    assert.match(await design.text(), /OpenClash 与流量卸载/);
    const guide = await fetch(new URL("/docs/development.html", origin));
    assert.equal(guide.status, 200);
    assert.match(await guide.text(), /OpenWrt 24\.10\.5/);
    for (const blockedPath of ["/.git/config", "/AGENTS.md", "/docs/validation/%2e%2e%2f%2e%2e%2f.git/config", "/demo.html?wrong"]) {
        assert.equal((await fetch(new URL(blockedPath, origin))).status, 404, blockedPath);
    }

    const { targetId } = await command("Target.createTarget", { url: "about:blank" });
    const { sessionId } = await command("Target.attachToTarget", { targetId, flatten: true });
    const call = (method, params) => command(method, params, sessionId);

    async function evaluate(expression) {
        const result = await call("Runtime.evaluate", { expression, returnByValue: true });
        assert(!result.exceptionDetails, JSON.stringify(result.exceptionDetails));
        return result.result.value;
    }

    async function screenshot(name) {
        const { data } = await call("Page.captureScreenshot", { format: "png" });
        await writeFile(join(screenshotDir, name), Buffer.from(data, "base64"));
    }

    async function navigate() {
        await call("Page.navigate", { url });
        for (let attempt = 0; attempt < 25; attempt++) {
            if (await evaluate("Boolean(document.querySelector('#view h1'))")) return;
            await sleep(100);
        }
        assert.fail("Demo did not render");
    }

    const click = selector => evaluate(`document.querySelector(${JSON.stringify(selector)}).click()`);
    const read = selector => evaluate(`document.querySelector(${JSON.stringify(selector)}).textContent.trim()`);
    const count = selector => evaluate(`document.querySelectorAll(${JSON.stringify(selector)}).length`);
    async function change(selector, value) {
        await evaluate(`(() => {
            const input = document.querySelector(${JSON.stringify(selector)});
            input.value = ${JSON.stringify(value)};
            input.dispatchEvent(new Event("change", { bubbles: true }));
        })()`);
    }

    await call("Emulation.setDeviceMetricsOverride", {
        width: 1390, height: 930, deviceScaleFactor: 1, mobile: false,
    });
    await navigate();
    assert.equal(await evaluate("location.href"), url);
    assert.equal(await count("tbody tr"), 5);
    assert.equal(await read("#device-title"), "小朋友的电脑");
    assert.equal(await count('[data-stage="record"][aria-pressed="true"]'), 1);
    assert.equal(await count('[data-action="pause"]'), 0);
    await screenshot("devices.png");

    await change("#device-filter", "online");
    assert.equal(await count("tbody tr"), 3);
    await click('[data-device="tablet"]');
    assert.equal(await read("#device-title"), "家用平板");
    await click('[data-action="manage"]');
    assert.equal(await read(".metric:nth-child(2) dd"), "2");
    assert.equal(await count('[data-stage="record"][aria-pressed="true"]'), 1);
    await click('[data-go="activity"]');
    assert.equal(await count("tbody tr"), 5);
    const tabletUpload = await read("#upload-total data");
    await change("#scope-device", "study");
    assert.equal(await count("tbody tr"), 12);
    assert.equal(await count("tbody .status[data-tone=info]"), 12);
    assert.notEqual(await read("#upload-total data"), tabletUpload);
    const totals = await evaluate(`["upload", "download"].map((direction, index) => {
        const rows = [...document.querySelectorAll("tbody tr")];
        const sum = rows.reduce((total, row) => total + Number(row.cells[3 + index].querySelector("data").value), 0);
        return [sum, Number(document.querySelector("#" + direction + "-total data").value)];
    })`);
    for (const [sum, visibleTotal] of totals) {
        assert(sum > 0);
        assert.equal(sum, visibleTotal);
    }
    assert.notEqual(totals[0][0], totals[1][0]);
    await screenshot("activity.png");

    await click('[data-page="apps"]');
    await click('[name="rule"][value="block"]');
    await click('#rule-form button[type="submit"]');
    await change("#preview-time", "20:00");
    assert.equal(await count(".domain-list .status[data-tone=info]"), 6);
    assert.equal(await read(".domain-list .status"), "仅记录");
    await change("#preview-time", "19:08");
    await click('[data-page="devices"]');
    await click('[data-stage="enforce"]');
    assert.equal(await count('[data-stage="enforce"][aria-pressed="true"]'), 1);
    await click('[data-page="apps"]');
    assert.equal(await count(".domain-list .status[data-tone=bad]"), 6);
    await screenshot("app-block.png");
    await change("#scope-device", "tablet");
    assert.equal(await count(".domain-list .status[data-tone=info]"), 6);

    await click('[data-page="activity"]');
    await change("#scope-device", "study");
    for (const domain of ["login", "api", "media"]) {
        await click(`[name="domains"][value="${domain}.clipbox.example"]`);
    }
    assert.equal(await read("#selected-count"), "已选 3 个域名");
    await change('[name="name"]', "短视频");
    await click('#group-form button[type="submit"]');
    assert.equal(await read(".columns > .card h2"), "短视频 · 策略预览");
    assert.equal(await count(".domain-list .status[data-tone=good]"), 3);
    await click('[name="rule"][value="block"]');
    await click('#rule-form button[type="submit"]');
    await click('[data-page="activity"]');
    assert.match(await evaluate(`document.querySelector('input[value="class.learning.example"]').closest('tr').lastElementChild.textContent`), /允许/);
    await change("#group-target", await evaluate(`[...document.querySelectorAll('#group-target option')].find(o => o.textContent === "短视频").value`));
    await click('[name="domains"][value="media.learning.example"]');
    await click('#group-form button[type="submit"]');
    assert.equal(await count(".domain-list .status[data-tone=bad]"), 4);
    await click('[name="rule"][value="allow"]');
    await click('#rule-form button[type="submit"]');
    await change("#preview-time", "20:00");
    assert.equal(await count(".domain-list .status[data-tone=bad]"), 4);
    assert.equal(await read(".domain-list .status"), "时段外拦截");
    await change("#preview-time", "19:00");

    await click('[data-page="devices"]');
    await change('[name="mode"]', "allowlist");
    await click('#schedule-form button[type="submit"]');
    await click('[data-page="activity"]');
    assert.match(await evaluate(`document.querySelector('input[value="class.learning.example"]').closest('tr').lastElementChild.textContent`), /未列入白名单/);
    assert.match(await evaluate(`document.querySelector('input[value="media.clipbox.example"]').closest('tr').lastElementChild.textContent`), /允许/);
    await click('[data-page="devices"]');
    await click('[data-action="pause"]');
    await click('[data-page="activity"]');
    assert.match(await evaluate(`document.querySelector('input[value="media.clipbox.example"]').closest('tr').lastElementChild.textContent`), /已暂停/);
    for (const [index, selector] of ["#upload-total data", "#download-total data"].entries()) {
        assert.equal(await evaluate(`Number(document.querySelector(${JSON.stringify(selector)}).value)`), totals[index][0]);
    }
    await click('[data-page="devices"]');
    await click('[data-stage="record"]');
    await click('[data-page="activity"]');
    assert.equal(await read("tbody .status"), "仅记录");
    await click('[data-page="devices"]');
    await click('[data-stage="enforce"]');
    await click('[data-action="pause"]');
    await click('[data-device="tablet"]');
    await click('[data-action="unmanage"]');
    assert.equal(await read(".metric:nth-child(2) dd"), "1");

    await call("Page.reload", {});
    for (let attempt = 0; attempt < 25; attempt++) {
        if (await evaluate("Boolean(document.querySelector('#view h1'))")) break;
        await sleep(100);
    }
    await click('[data-page="apps"]');
    assert.equal(await count('[data-group]'), 2);
    assert.equal(await count(".domain-list .status[data-tone=bad]"), 6);
    await call("Emulation.setDeviceMetricsOverride", {
        width: 390, height: 844, deviceScaleFactor: 1, mobile: true,
    });
    for (const name of ["devices", "activity", "apps"]) {
        await click(`[data-page="${name}"]`);
        assert.equal(await evaluate("document.documentElement.scrollWidth <= 390"), true, name);
    }
    await evaluate(`(() => {
        const key = "family-access-demo-v2";
        const previous = JSON.parse(localStorage.getItem(key));
        delete previous.settings.study.stage;
        localStorage.setItem(key, JSON.stringify(previous));
    })()`);
    await call("Page.reload", {});
    for (let attempt = 0; attempt < 25; attempt++) {
        if (await evaluate("Boolean(document.querySelector('#view h1'))")) break;
        await sleep(100);
    }
    assert.equal(await count('[data-stage="record"][aria-pressed="true"]'), 1);
    await click('[data-page="apps"]');
    assert.equal(await count('[name="rule"][value="block"]:checked'), 1);
    assert.equal(await read(".domain-list .status"), "仅记录");
    console.log(JSON.stringify({
        status: "pass",
        url,
        browser: (await command("Browser.getVersion")).product,
        cases: ["http_and_design", "static_routes", "device_discovery_and_online_filter",
            "enroll_and_unenroll", "new_device_records_by_default", "device_scoped_activity",
            "bidirectional_device_totals_match_domain_rows", "save_rules_without_enforcing",
            "enable_preconfigured_rules", "group_block_six_domains",
            "per_device_policy", "create_custom_group", "append_domains", "keep_other_domains",
            "time_boundary", "whitelist", "pause_resume", "return_to_record_ignores_pause",
            "traffic_values_persist_across_modes", "browser_persistence", "mobile_layout",
            "legacy_browser_settings_migrate_to_record_and_keep_rules"],
    }));
} finally {
    browser.kill();
    if (preview) {
        preview.server.closeAllConnections();
        await new Promise(resolve => preview.server.close(resolve));
    }
}
