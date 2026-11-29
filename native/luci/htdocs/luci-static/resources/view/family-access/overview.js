'use strict';
'require view';
'require rpc';
'require ui';

const status = rpc.declare({ object: 'family-access', method: 'status' });
const targets = rpc.declare({ object: 'family-access', method: 'targets', params: ['id', 'day', 'page', 'query'] });
const groupDomain = rpc.declare({ object: 'family-access', method: 'group', params: ['domain', 'group'] });
const change = rpc.declare({ object: 'family-access', method: 'change', params: ['rule', 'remove'] });
const repair = rpc.declare({ object: 'family-access', method: 'repair', params: ['revision', 'index'] });
const weekdays = ['周日', '周一', '周二', '周三', '周四', '周五', '周六'];
const blankWindow = () => ({ days: [0, 1, 2, 3, 4, 5, 6], start: '', end: '' });
const blockTone = (policy, live) => !policy || policy.mode === 'record' ? 'neutral' :
    !live.can_enforce ? 'neutral' : (live.active || []).includes(policy.id) ? 'blocked' : 'allowed';

function metric(label, value) {
    return E('div', { class: 'fa-metric' }, [E('dt', label), E('dd', value)]);
}

function section(title, children) {
    return E('section', { class: 'fa-card' }, [E('h3', title), ...children]);
}

function size(bytes) {
    if (!bytes)
        return '0 B';
    if (bytes < 1024)
        return bytes + ' B';
    const unit = bytes < 1024 ** 2 ? 1 : bytes < 1024 ** 3 ? 2 : 3;
    return (bytes / 1024 ** unit).toFixed(1) + ' ' + ['B', 'KiB', 'MiB', 'GiB'][unit];
}

function td(text) {
    return E('td', { class: 'td' }, String(text));
}

function table(head, rows) {
    return E('div', { class: 'fa-table-wrap' }, E('table', { class: 'table fa-table' }, [
        E('thead', E('tr', { class: 'tr table-titles' }, head.map(label => E('th', { class: 'th' }, label)))),
        E('tbody', rows)
    ]));
}

function policyStatus(policy, live) {
    if (!policy)
        return '未纳管';
    if (policy.mode === 'record')
        return '仅记录 · 时段不生效';
    if (!live.can_enforce)
        return '执行规则 · 暂停执行';
    if ((live.active || []).includes(policy.id))
        return policy.paused ? '已暂停上网' : '时段外 · 已限制上网';
    return '允许上网 · 时段规则已启用';
}

return view.extend({
    handleSave: null,
    handleSaveApply: null,
    handleReset: null,

    load() {
        return status();
    },

    render(response) {
        this.panel = E('div');
        this.overview = response;
        window.addEventListener('hashchange', () => this.renderPage());
        this.renderPage();
        return E('div', { class: 'family-access' }, [
            E('link', { rel: 'stylesheet', href: L.resource('family-access/overview.css') }),
            E('h2', '家庭上网管理'), this.panel
        ]);
    },

    async refresh() {
        try {
            this.overview = await status();
            return this.renderPage();
        } catch (error) {
            ui.addNotification(null, E('p', error.message), 'error');
        }
    },

    renderPage() {
        const route = new URLSearchParams(location.hash.slice(1));
        const id = route.get('device');
        if (id && this.overview.ok)
            return this.showDevice(id, route.get('day'));
        return this.show(this.overview);
    },

    openDevice(id, day) {
        const route = new URLSearchParams({ device: id });
        if (day)
            route.set('day', day);
        location.hash = route.toString();
    },

    show(response) {
        this.panel.replaceChildren();
        if (!response.ok) {
            this.panel.appendChild(E('p', response.error || '无法读取服务状态'));
            return;
        }
        const live = response.state;
        const policies = new Map((response.policies || []).map(policy => [policy.id, policy]));
        const discovered = new Map((live.devices || []).map(device => [device.id, device]));
        const ids = new Set([...discovered.keys(), ...policies.keys()]);
        const rows = Array.from(ids).map(id => {
            const device = discovered.get(id);
            const policy = policies.get(id);
            const name = policy?.name || device?.name || id;
            return E('tr', { class: 'tr' }, [
                td(name), td(device?.ips?.join('，') || id), td(device?.online ? '在线' : '最近出现'),
                E('td', { class: 'td' }, E('span', { class: 'fa-status fa-' + blockTone(policy, live) }, policyStatus(policy, live))), E('td', { class: 'td' }, E('button', {
                    type: 'button', class: 'btn cbi-button cbi-button-action',
                    click: () => this.openDevice(id)
                }, '设备详情'))
            ]);
        });
        const history = [];
        for (const day of (response.usage || []).slice().reverse()) {
            for (const [id, bytes] of Object.entries(day.devices || {})) {
                const name = policies.get(id)?.name || discovered.get(id)?.name || id;
                history.push(E('tr', { class: 'tr' }, [
                    td(day.date), td(name), td(size(bytes.upload)), td(size(bytes.download)),
                    E('td', { class: 'td' }, E('button', {
                        type: 'button', class: 'btn cbi-button',
                        click: () => this.openDevice(id, day.date)
                    }, '访问目标'))
                ]));
            }
        }
        this.panel.appendChild(E('p', '采集接口 ' + (live.lan || '等待启动') + '　路由器时间 ' + (live.updated || '—') + (live.timezone ? ' · ' + live.timezone : '')));
        for (const message of new Set([live.reason, live.issue, live.history_issue, response.config_issue].filter(Boolean)))
            this.panel.appendChild(E('p', { class: 'alert-message warning' }, message));
        const invalid = response.invalid || [];
        if (invalid.length || (response.config_issue && response.revision)) {
            const rows = invalid.map((entry, index) => E('li', [
                (entry.id || '未识别设备') + ' · ' + entry.reason + ' ',
                E('button', { type: 'button', class: 'btn', click: () => this.repairSettings(response.revision, index) }, '移除无效条目')
            ]));
            if (response.config_issue && response.revision)
                rows.push(E('li', E('button', {
                    type: 'button', class: 'btn cbi-button-negative', click: () => this.repairSettings(response.revision, -1)
                }, '备份并重置设置')));
            this.panel.appendChild(E('ul', rows));
        }
        this.panel.appendChild(E('section', { class: 'fa-card fa-list' }, [
            E('h3', '在线设备'),
            rows.length ? table(['设备', '地址', '状态', '纳管模式', '操作'], rows) : E('p', '等待设备发现。'),
            E('div', { class: 'cbi-page-actions' }, [
                E('button', { type: 'button', class: 'btn cbi-button', click: () => this.refresh() }, '刷新'),
                ' ',
                E('button', {
                    type: 'button', class: 'btn cbi-button',
                    click: () => this.edit({ id: '', name: '', mode: 'record', paused: false, windows: [] }, live)
                }, '添加固定 IP 或 MAC')
            ])
        ]));
        this.panel.appendChild(E('section', { class: 'fa-card fa-list' }, [
            E('h3', '近 7 天设备流量'),
            E('p', '统计来自可见连接样本。短连接和加速路径的统计覆盖可能不完整。'),
            E('p', live.domain_source ? '已连接 OpenClash 域名来源。匹配到同一连接的域名会显示在访问目标中。' : '当前记录目标 IP。'),
            history.length ? table(['日期', '设备', '上行', '下行', '记录'], history) : E('p', '等待纳管设备产生可采集的流量。')
        ]));
    },

    repairSettings(revision, index) {
        const reset = index < 0;
        const apply = async () => {
            try {
                const result = await repair(revision, index);
                if (!result.ok)
                    throw new Error(result.error || '修复失败');
                ui.hideModal();
                await this.refresh();
            } catch (error) {
                ui.addNotification(null, E('p', error.message), 'error');
            }
        };
        ui.showModal('修复设备设置', [
            E('p', reset ? '将备份损坏的设置文件，并清空纳管列表。' : '将移除此条无效设置。'),
            E('div', { class: 'right cbi-page-actions' }, [
                E('button', { type: 'button', class: 'btn', click: () => ui.hideModal() }, '取消'),
                E('button', { type: 'button', class: 'btn cbi-button-positive', click: apply }, '确认')
            ])
        ]);
    },

    showDevice(id, requestedDay) {
        const response = this.overview;
        const live = response.state;
        const matching = (response.usage || []).filter(day => Object.hasOwn(day.devices || {}, id)).reverse();
        const today = (live.updated || '').slice(0, 10);
        const dates = Array.from(new Set([today, ...matching.map(day => day.date)].filter(Boolean))).sort().reverse();
        const date = dates.includes(requestedDay) ? requestedDay : dates[0];
        const device = (live.devices || []).find(item => item.id === id);
        const policy = (response.policies || []).find(item => item.id === id);
        const name = policy?.name || device?.name || id;
        const selected = matching.find(day => day.date === date)?.devices?.[id] || {};
        const total = matching.reduce((sum, day) => ({
            upload: sum.upload + day.devices[id].upload,
            download: sum.download + day.devices[id].download
        }), { upload: 0, download: 0 });
        const targetCount = E('dd', '—');
        const back = E('a', { class: 'fa-back', href: location.pathname + location.search }, '← 设备列表');
        back.addEventListener('click', event => {
            event.preventDefault();
            history.pushState(null, '', location.pathname + location.search);
            this.renderPage();
        });
        const datesInput = E('select', { class: 'cbi-input-select', 'aria-label': '访问日期' },
            dates.map(day => E('option', { value: day, selected: day === date ? '' : null }, day)));
        datesInput.addEventListener('change', () => this.openDevice(id, datesInput.value));
        const windows = (policy?.windows || []).map(item => E('li', [
            E('span', item.days.length === 7 ? '每天' : item.days.map(day => weekdays[day]).join('、')),
            E('strong', item.start + '–' + item.end)
        ]));
        const editor = E('div', { class: 'fa-editor' });
        const overview = E('aside', { class: 'fa-sidebar', 'aria-label': '设备概况' }, [
            section('管理配置', [
                E('p', { class: 'fa-mode-caption' }, !policy ? '此设备未纳管。' :
                    policy.mode === 'record' ? '记录访问和流量，保存的时段暂不执行。' :
                    !live.can_enforce ? live.reason :
                    policy.paused ? '暂停期间禁止通过路由器上网。' : '只在允许时段内通过路由器上网。'),
                windows.length ? E('ul', { class: 'fa-windows' }, windows) : '',
                E('button', {
                    type: 'button', class: 'btn cbi-button cbi-button-action',
                    click: () => {
                        editor.replaceChildren(this.settingsForm(
                            policy || { id, name, mode: 'record', paused: false, windows: [] },
                            live, Boolean(policy), () => editor.replaceChildren()
                        ));
                        editor.querySelector('select[name="access-mode"]').focus();
                    }
                }, policy ? '编辑管理配置' : '纳管设备'),
                editor
            ]),
            section('流量统计', [E('dl', { class: 'fa-totals' }, [
                E('div', [E('dt', '近 7 天上传'), E('dd', size(total.upload))]),
                E('div', [E('dt', '近 7 天下载'), E('dd', size(total.download))])
            ])])
        ]);
        const filter = E('input', { type: 'search', class: 'cbi-input-text', placeholder: '域名、IP 或应用分组' });
        const list = E('div', { 'aria-live': 'polite' }, E('p', '正在读取访问记录…'));
        let query = '';
        let request = 0;
        const load = async (page = 0) => {
            const number = ++request;
            try {
                const result = await targets(id, date, page, query);
                if (number !== request)
                    return;
                if (!result.ok)
                    throw new Error(result.error || '访问记录读取失败');
                const pageCount = Math.max(1, Math.ceil(result.total / result.page_size));
                if (page >= pageCount) {
                    await load(pageCount - 1);
                    return;
                }
                if (!query)
                    targetCount.textContent = String(result.total);
                const rows = result.rows.map(row =>
                    E('tr', { class: 'tr' }, [
                        td(row.domain || '—'),
                        td(row.address === 'other' ? '旧版合并记录' : row.address),
                        td(row.group || '—'),
                        td(size(row.upload)), td(size(row.download)),
                        E('td', { class: 'td' }, row.domain ? E('button', {
                            type: 'button', class: 'btn cbi-button',
                            click: () => this.editDomainGroup(row, async () => {
                                ui.hideModal();
                                await load(page);
                            })
                        }, '归组') : '—')
                    ]));
                const apps = result.apps.map(app => E('tr', { class: 'tr' },
                    [td(app.group), td(size(app.upload)), td(size(app.download))]));
                list.replaceChildren(
                    ...(apps.length ? [E('h4', '按应用汇总'), table(['应用分组', '上行', '下行'], apps)] : []),
                    rows.length ? table(['域名', '目标 IP', '应用分组', '上行', '下行', '操作'], rows) : E('p', '没有匹配的访问记录。'),
                    E('div', { class: 'cbi-page-actions' }, [
                        E('button', { type: 'button', class: 'btn', disabled: page === 0 ? '' : null, click: () => load(page - 1) }, '上一页'),
                        '　第 ' + (page + 1) + ' / ' + pageCount + ' 页 · ' + result.total + ' 条　',
                        E('button', { type: 'button', class: 'btn', disabled: page + 1 >= pageCount ? '' : null, click: () => load(page + 1) }, '下一页')
                    ])
                );
            } catch (error) {
                list.replaceChildren(E('p', error.message));
            }
        };
        const search = (event) => {
            event.preventDefault();
            query = filter.value.trim();
            return load();
        };
        this.panel.replaceChildren(
            E('nav', { class: 'fa-toolbar', 'aria-label': '设备页面' }, [
                back,
                E('button', { type: 'button', class: 'btn cbi-button', click: () => this.refresh() }, '刷新数据')
            ]),
            E('div', { class: 'fa-device-heading' }, [
                E('div', [
                    E('h3', name),
                    E('p', { class: 'fa-muted' }, [id, ...(device?.ips || []).filter(ip => ip !== id)].join(' · '))
                ]),
                E('span', { class: 'fa-status fa-' + blockTone(policy, live) }, policyStatus(policy, live))
            ]),
            E('dl', { class: 'fa-metrics', 'aria-label': '所选日期统计' }, [
                metric('上传', size(selected.upload)),
                metric('下载', size(selected.download)),
                E('div', { class: 'fa-metric' }, [E('dt', '访问目标'), targetCount])
            ]),
            E('div', { class: 'fa-columns' }, [
                section('访问目标', [
                    E('form', { submit: search, class: 'fa-filters' }, [
                        E('label', ['日期 ', datesInput]),
                        E('label', ['搜索 ', filter]),
                        E('button', { type: 'submit', class: 'btn' }, '搜索')
                    ]),
                    list
                ]),
                overview
            ])
        );
        return date ? load() : list.replaceChildren(E('p', '等待采集服务启动。'));
    },

    editDomainGroup(row, back) {
        const field = E('input', { class: 'cbi-input-text', maxlength: 60, value: row.group || '' });
        const save = async () => {
            try {
                const result = await groupDomain(row.domain, field.value.trim());
                if (!result.ok)
                    throw new Error(result.error || '分组保存失败');
                await back();
            } catch (error) {
                ui.addNotification(null, E('p', error.message), 'error');
            }
        };
        ui.showModal('域名归组', [
            E('p', row.domain),
            E('p', E('label', ['应用名称 ', field])),
            E('p', '使用相同名称将多个域名归为一个应用，留空可移除分组。'),
            E('div', { class: 'right cbi-page-actions' }, [
                E('button', { type: 'button', class: 'btn', click: back }, '返回'), ' ',
                E('button', { type: 'button', class: 'btn cbi-button-positive', click: save }, '保存')
            ])
        ]);
    },

    edit(policy, live) {
        ui.showModal('设备设置', [this.settingsForm(policy, live, false, () => ui.hideModal())]);
    },

    settingsForm(policy, live, enrolled, close) {
        const id = E('input', { class: 'cbi-input-text', value: policy.id, readonly: policy.id ? '' : null });
        const name = E('input', { class: 'cbi-input-text', value: policy.name, maxlength: 120 });
        const disableEnforcement = !live.can_enforce && policy.mode !== 'enforce';
        const mode = E('select', { class: 'cbi-input-select', name: 'access-mode' }, [
            E('option', { value: 'record' }, '仅记录'),
            E('option', { value: 'schedule', disabled: disableEnforcement ? '' : null }, '按时段上网'),
            E('option', { value: 'pause', disabled: disableEnforcement ? '' : null }, '暂停上网')
        ]);
        mode.value = policy.mode === 'record' ? 'record' : policy.paused ? 'pause' : 'schedule';
        const windows = E('div', { class: 'fa-slots' });
        const formError = E('p', { class: 'fa-error', role: 'alert', hidden: '' });
        const guidance = E('p', { class: 'fa-muted' });
        const add = E('button', {
            type: 'button', class: 'btn cbi-button',
            click: () => addWindow(blankWindow()).focus()
        }, '添加允许时段');
        const schedule = E('div', { class: 'fa-schedule' }, [
            E('strong', '每周允许时段'), windows, add
        ]);
        function showError(message) {
            formError.textContent = message;
            formError.hidden = !message;
        }
        function addWindow(value) {
            const start = E('input', { type: 'time', value: value.start });
            const end = E('input', { type: 'time', value: value.end });
            const days = weekdays.map((label, day) => {
                const field = E('input', { type: 'checkbox', checked: value.days.includes(day) ? '' : null });
                return { day, field, label: E('label', [field, label]) };
            });
            const row = E('fieldset', { class: 'fa-slot' }, [
                E('div', { class: 'fa-times' }, [E('label', ['开始', start]), E('label', ['结束', end])]),
                E('div', { class: 'fa-days', role: 'group', 'aria-label': '允许上网的星期' }, days.map(item => item.label)),
                E('button', { type: 'button', class: 'btn cbi-button', click: () => row.remove() }, '删除时段')
            ]);
            row.readWindow = () => ({ start: start.value, end: end.value, days: days.filter(day => day.field.checked).map(day => day.day) });
            windows.appendChild(row);
            return start;
        }
        const saved = policy.windows || [];
        for (const value of saved)
            addWindow(value);

        function updateMode() {
            schedule.hidden = mode.value !== 'schedule';
            guidance.textContent = {
                record: '记录访问和流量。已保存的时段供以后使用。',
                schedule: '至少添加一个允许时段。其余时间禁止通过路由器上网。',
                pause: '暂停后立即限制设备通过路由器上网，已保存的时段会保留。'
            }[mode.value];
            showError('');
        }
        mode.addEventListener('change', updateMode);
        updateMode();

        const save = async remove => {
            showError('');
            const collecting = mode.value === 'record';
            const scheduled = mode.value === 'schedule';
            const draftWindows = scheduled ? Array.from(windows.children, row => row.readWindow()) : saved;
            if (!remove && scheduled) {
                if (!draftWindows.length) {
                    showError('请先添加一个允许时段。');
                    add.focus();
                    return;
                }
                const incomplete = draftWindows.findIndex(w => !w.start || !w.end || w.start === w.end || !w.days.length);
                if (incomplete !== -1) {
                    showError('第 ' + (incomplete + 1) + ' 个时段需要不同的开始、结束时间和至少一天。');
                    windows.children[incomplete].querySelector('input').focus();
                    return;
                }
            }
            const draft = {
                id: id.value.trim(), name: name.value.trim(), mode: collecting ? 'record' : 'enforce',
                paused: mode.value === 'pause', windows: draftWindows
            };
            try {
                const result = await change(JSON.stringify(remove ? policy : draft), remove);
                if (!result.ok)
                    throw new Error(result.error || '保存失败');
                close();
                await this.refresh();
            } catch (error) {
                showError(error.message);
            }
        };
        return E('form', { class: 'family-access fa-settings', submit: event => {
            event.preventDefault();
            return save(false);
        } }, [
            !policy.id ? E('label', ['MAC 或固定 IP ', id]) : '',
            E('label', ['设备名称', name]),
            E('label', ['上网方式', mode]),
            disableEnforcement ? E('p', { class: 'fa-muted' }, live.reason || '规则执行暂不可用。') : '',
            guidance, schedule, formError,
            E('div', { class: 'fa-form-actions' }, [
                E('button', { type: 'submit', class: 'btn cbi-button cbi-button-positive' }, '保存'),
                E('button', { type: 'button', class: 'btn cbi-button', click: close }, '取消'),
                enrolled ? E('button', { type: 'button', class: 'btn cbi-button cbi-button-negative', click: () => save(true) }, '解除纳管') : ''
            ])
        ]);
    }
});
