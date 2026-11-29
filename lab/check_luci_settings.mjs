import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { runInNewContext } from "node:vm";

const source = await readFile(new URL(
    "../native/luci/htdocs/luci-static/resources/view/family-access/overview.js",
    import.meta.url
), "utf8");
const calls = [];
function element(tag, attrs, children) {
    if (attrs == null || typeof attrs !== "object" || Array.isArray(attrs) || attrs.tag) {
        children = attrs;
        attrs = {};
    }
    return {
        tag, attrs, children: [children].flat(Infinity).filter(child => child != null), value: attrs.value ?? "", checked: attrs.checked != null,
        textContent: "", hidden: attrs.hidden != null,
        appendChild(child) { this.children.push(child); },
        addEventListener(type, listener) { this[type] = listener; },
        querySelector(tagName) { return find(this, node => node.tag === tagName); },
        focus() { this.focused = true; },
    };
}
const view = runInNewContext("(() => {" + source + "\n})()", {
    E: element,
    view: { extend: spec => spec },
    rpc: {
        declare({ method }) {
            return (...args) => {
                calls.push([method, ...args]);
                return Promise.resolve({ ok: true, state: {}, policies: [], usage: [] });
            };
        },
    },
    ui: {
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
assert.deepEqual(stored.windows, [{ days: [0,1,2,3,4,5,6], start:"18:30", end:"20:00" }]);
console.log("LuCI mode preservation, retained schedules, inline validation and scheduling passed");
