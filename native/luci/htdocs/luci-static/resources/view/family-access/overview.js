'use strict';
'require view';
'require rpc';
'require ui';

const status = rpc.declare({ object: 'family-access', method: 'status' });
const targets = rpc.declare({ object: 'family-access', method: 'targets', params: ['id', 'day', 'page', 'query'] });
const mappings = rpc.declare({ object: 'family-access', method: 'mappings', params: ['page', 'query'] });
const exportMappings = rpc.declare({ object: 'family-access', method: 'mapping_export', params: ['after'] });
const clearMappings = rpc.declare({ object: 'family-access', method: 'mapping_clear' });
const subscriptions = rpc.declare({ object: 'family-access', method: 'subscriptions', params: ['page', 'query'] });
const changeSubscription = rpc.declare({ object: 'family-access', method: 'subscription_change', params: ['id', 'action'] });
const groupDomain = rpc.declare({ object: 'family-access', method: 'group', params: ['domain', 'group'] });
const change = rpc.declare({ object: 'family-access', method: 'change', params: ['rule', 'remove'] });
const repair = rpc.declare({ object: 'family-access', method: 'repair', params: ['revision', 'index'] });
const managedFilterKey = 'family-access:managed-only';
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
        E('thead', [E('tr', { class: 'tr table-titles' }, head.map(label => E('th', { class: 'th', scope: 'col' }, label)))]),
        E('tbody', rows)
    ]));
}

function pageActions(page, pageCount, total, load) {
    return E('div', { class: 'cbi-page-actions' }, [
        E('button', { type: 'button', class: 'btn', disabled: page === 0 ? '' : null, click: () => load(page - 1) }, '上一页'),
        '　第 ' + (page + 1) + ' / ' + pageCount + ' 页 · ' + total + ' 条　',
        E('button', { type: 'button', class: 'btn', disabled: page + 1 >= pageCount ? '' : null, click: () => load(page + 1) }, '下一页')
    ]);
}

function policyStatus(policy, live) {
    if (!policy)
        return '未纳管';
    if (policy.mode === 'record')
        return '仅记录';
    if (!live.can_enforce)
        return '执行规则 · 暂停执行';
    if ((live.active || []).includes(policy.id))
        return policy.paused ? '已暂停上网' : '时段外 · 已限制上网';
    return '允许上网 · 时段规则已启用';
}

function categoryStatus(policy, live) {
    if (policy.mode === 'record')
        return '分类名单已保存为草稿。';
    if (policy.paused || (live.active || []).includes(policy.id))
        return '当前禁止上网，分类名单待用。';
    if (!live.can_enforce)
        return '时段暂停执行，分类名单待用。';
    const active = (live.category_active || []).includes(policy.id);
    const addressIssue = (live.category_address || []).includes(policy.id);
    if (active)
        return live.category_issue || (addressIssue ? '分类名单已对匹配的固定 IP 生效，请核对其余地址。' : '分类名单已生效。');
    if (addressIssue)
        return '当前设备地址与名单中的固定 IP 不匹配。';
    return live.category_issue || '等待分类名单同步。';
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
        try {
            this.managedOnly = localStorage.getItem(managedFilterKey) === '1';
        } catch {
            this.managedOnly = false;
        }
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
        if (this.overview.ok && route.get('view') === 'subscriptions')
            return this.showSubscriptions();
        if (this.overview.ok && (route.get('view') === 'mappings' || route.get('day') === 'mappings'))
            return this.showMappings(route.get('query') || '');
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
        const ids = this.managedOnly ? policies.keys() : new Set([...discovered.keys(), ...policies.keys()]);
        const sortedIDs = Array.from(ids).sort((a, b) => Number(policies.has(b)) - Number(policies.has(a)));
        const rows = sortedIDs.map(id => {
            const device = discovered.get(id);
            const policy = policies.get(id);
            const name = policy?.name || device?.name || id;
            return E('tr', { class: 'tr' }, [
                td(name),
                E('td', { class: 'td fa-device-note' }, policy?.note || '—'),
                td(device?.ips?.join('，') || id), td(device?.online ? '在线' : '最近出现'),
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
        const filter = E('input', { type: 'checkbox', checked: this.managedOnly ? '' : null });
        filter.addEventListener('change', () => {
            this.managedOnly = filter.checked;
            try {
                localStorage.setItem(managedFilterKey, filter.checked ? '1' : '0');
            } catch {
                // The current tab can still use the filter.
            }
            this.show(response);
            this.panel.querySelector('.fa-managed-filter input').focus();
        });
        this.panel.appendChild(E('section', { class: 'fa-card fa-list' }, [
            E('div', { class: 'fa-device-list-heading' }, [
                E('h3', '在线设备'),
                E('label', { class: 'fa-managed-filter' }, [filter, '仅看已纳管'])
            ]),
            rows.length ? table(['设备', '备注', '地址', '状态', '纳管模式', '操作'], rows) :
                E('p', this.managedOnly ? '还没有纳管设备。' : '等待设备发现。'),
            E('div', { class: 'cbi-page-actions' }, [
                E('button', { type: 'button', class: 'btn cbi-button', click: () => this.refresh() }, '刷新'),
                ' ',
                E('a', { class: 'btn cbi-button', href: '#view=mappings' }, '历史域名映射'),
                ' ',
                E('a', { class: 'btn cbi-button', href: '#view=subscriptions' }, '应用规则订阅'),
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
            E('p', [
                live.dns_capture === 'listening' ? '正在采集受管设备的 DNS 应答。' :
                    live.dns_capture === 'unavailable' ? '当前无法采集 LAN DNS 应答。' : '',
                live.domain_source ? '可读取 OpenClash 连接。' : ''
            ].filter(Boolean).join(' ') || '当前记录目标 IP。'),
            live.dns_cache_evictions || live.dns_observations_dropped ? E('p', { class: 'alert-message warning' },
                '本次 DNS 采集期间，缓存满时淘汰 ' + (live.dns_cache_evictions || 0) +
                ' 条旧地址，丢弃 ' + (live.dns_observations_dropped || 0) + ' 条待归档应答。') : '',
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

    showSubscriptions() {
        const content = E('div', { 'aria-live': 'polite' }, E('p', '正在读取规则库…'));
        const notice = E('p', { role: 'status', hidden: '' });
        const filter = E('input', { type: 'search', class: 'cbi-input-text', placeholder: '分组、分类、域名或 IP', 'aria-label': '搜索规则库' });
        let query = '';
        let request = 0;
        const format = value => value && !value.startsWith('0001-') ? new Date(value).toLocaleString() : '—';
        const apply = async (event, action) => {
            const button = event.currentTarget;
            button.disabled = true;
            notice.hidden = false;
            try {
                const reply = await changeSubscription('catalog', action);
                if (!reply.ok)
                    throw new Error(reply.error || '规则库操作失败');
                notice.textContent = action === 'disable' ? '已停用整库同步' : '已安排同步，请刷新状态查看结果';
                await load();
            } catch (error) {
                notice.textContent = error.message;
            } finally {
                button.disabled = false;
            }
        };
        const load = async (page = 0) => {
            const number = ++request;
            try {
                const result = await subscriptions(page, query);
                if (number !== request)
                    return;
                if (!result.ok)
                    throw new Error(result.error || '无法读取规则库');
                const pages = Math.max(1, Math.ceil(result.total / result.page_size));
                if (page >= pages)
                    return load(pages - 1);
                const { version, sync } = result;
                const rows = result.rows.map(row => E('tr', { class: 'tr' }, [
                    td(row.id === row.name ? row.name : row.name + ' · ' + row.id),
                    td(row.categories?.join('、') || '—'), td(row.domains), td(row.ips)
                ]));
                const match = result.group || result.hint;
                content.replaceChildren(
                    E('p', [result.enabled ? '自动同步已启用' : '自动同步已停用',
                        ' · ' + version.groups + ' 个分组 · ' + version.domains + ' 条域名规则 · ' + version.ips + ' 个 IP 网段']),
                    E('p', '上次检查 ' + format(sync.checked) + ' · 规则版本 ' + format(version.updated) +
                        (sync.source ? ' · ' + sync.source : '')),
                    sync.error ? E('p', { class: 'alert-message warning' }, sync.error) : '',
                    E('div', { class: 'cbi-page-actions' }, [
                        E('button', { type: 'button', class: 'btn cbi-button', click: event =>
                            apply(event, result.enabled ? 'disable' : 'enable')
                        }, result.enabled ? '停用整库同步' : '启用整库同步'),
                        ' ',
                        result.enabled ? E('button', { type: 'button', class: 'btn cbi-button',
                            click: event => apply(event, 'sync') }, '立即同步') : ''
                    ]),
                    match ? E('p', (result.group ? '域名分组 ' : '候选 ') + match) : '',
                    rows.length ? table(['规则分组', '分类', '域名规则', 'IP 网段'], rows) : E('p', query ? '没有匹配的规则分组' : '等待首轮同步'),
                    pageActions(page, pages, result.total, load),
                    E('p', ['来源 ', E('a', { href: result.source, target: '_blank', rel: 'noopener noreferrer' }, 'MetaCubeX/meta-rules-dat')])
                );
            } catch (error) {
                if (number === request)
                    content.replaceChildren(E('p', error.message));
            }
        };
        this.panel.replaceChildren(
            E('nav', { class: 'fa-toolbar', 'aria-label': '应用规则库页面' }, [
                E('a', { class: 'fa-back', href: '#' }, '← 设备列表'),
                E('button', { type: 'button', class: 'btn cbi-button', click: () => load() }, '刷新状态')
            ]),
            section('应用规则库', [
                E('form', { class: 'fa-filters', submit: event => {
                    event.preventDefault();
                    query = filter.value.trim();
                    return load();
                } }, [filter, E('button', { type: 'submit', class: 'btn cbi-button' }, '查找')]),
                notice,
                content
            ])
        );
        return load();
    },

    showMappings(initialQuery = '') {
        const issue = this.overview.state.mapping_issue;
        const filter = E('input', { type: 'search', class: 'cbi-input-text', placeholder: '域名或 IP', value: initialQuery, 'aria-label': '搜索域名或 IP' });
        const list = E('div', { 'aria-live': 'polite' }, E('p', '正在读取历史域名映射…'));
        let query = initialQuery;
        let request = 0;
        const load = async (page = 0) => {
            const number = ++request;
            try {
                const result = await mappings(page, query);
                if (number !== request)
                    return;
                if (!result.ok)
                    throw new Error(result.error || '历史域名映射读取失败');
                const pageCount = Math.max(1, Math.ceil(result.total / result.page_size));
                if (page >= pageCount)
                    return load(pageCount - 1);

                const rows = result.rows.map(row => {
                    const sources = [
                        row.sources & 1 ? '连接匹配' : '',
                        row.sources & 2 ? 'DNS 应答' : '',
                        row.sources & 4 ? '端口关联候选' : ''
                    ].filter(Boolean);
                    return E('tr', { class: 'tr' }, [td(row.domain), td(row.address), td(row.last_seen), td(sources.join('、'))]);
                });
                list.replaceChildren(
                    rows.length ? table(['域名', 'IP 地址', '最近记录日', '来源'], rows) : E('p', '没有匹配的历史域名映射。'),
                    pageActions(page, pageCount, result.total, load)
                );
            } catch (error) {
                if (number === request)
                    list.replaceChildren(E('p', error.message));
            }
        };
        const search = event => {
            event.preventDefault();
            query = filter.value.trim();
            return load();
        };
        const exportButton = E('button', {
            type: 'button', class: 'btn cbi-button', click: async () => {
                exportButton.disabled = clearButton.disabled = true;
                exportButton.textContent = '正在导出…';
                try {
                    const chunks = ['['];
                    let cursor = '';
                    do {
                        const result = await exportMappings(cursor);
                        if (!result.ok)
                            throw new Error(result.error || '导出历史域名映射失败');
                        if (result.rows.length)
                            chunks.push((cursor ? ',\n' : '\n') + result.rows.map(row => JSON.stringify(row)).join(',\n'));
                        cursor = result.next;
                    } while (cursor);
                    chunks.push('\n]\n');
                    const url = URL.createObjectURL(new Blob(chunks, { type: 'application/json' }));
                    const link = E('a', { href: url, download: 'family-access-domain-mappings.json' });
                    document.body.appendChild(link);
                    link.click();
                    link.remove();
                    setTimeout(() => URL.revokeObjectURL(url), 1000);
                } catch (error) {
                    ui.addNotification(null, E('p', error.message), 'error');
                } finally {
                    exportButton.disabled = clearButton.disabled = false;
                    exportButton.textContent = '导出 JSON';
                }
            }
        }, '导出 JSON');
        const clearButton = E('button', {
            type: 'button', class: 'btn cbi-button', click: () => {
                const confirm = E('button', {
                    type: 'button', class: 'btn cbi-button-negative', click: async () => {
                        confirm.disabled = true;
                        try {
                            const result = await clearMappings();
                            if (!result.ok)
                                throw new Error(result.error || '清空历史域名映射失败');
                            ui.hideModal();
                            await load();
                        } catch (error) {
                            confirm.disabled = false;
                            ui.addNotification(null, E('p', error.message), 'error');
                        }
                    }
                }, '确认清空');
                ui.showModal('清空历史域名映射', [
                    E('p', '将清空当前全局映射。访问明细和升级前的备份文件仍保存在路由器上。后续流量会重新积累映射。'),
                    E('div', { class: 'right cbi-page-actions' }, [
                        E('button', { type: 'button', class: 'btn', click: () => ui.hideModal() }, '取消'), confirm
                    ])
                ]);
            }
        }, '清空映射');
        this.panel.replaceChildren(
            E('nav', { class: 'fa-toolbar', 'aria-label': '历史域名映射页面' }, [
                E('a', { class: 'fa-back', href: '#' }, '← 设备列表'),
                E('button', { type: 'button', class: 'btn cbi-button', click: () => this.refresh() }, '刷新数据')
            ]),
            section('历史域名映射', [
                E('p', '全局映射会长期保留，包含受管设备收到的 DNS 应答。'),
                issue ? E('p', { class: 'alert-message warning' }, issue) : '',
                E('form', { submit: search, class: 'fa-filters' }, [
                    filter,
                    E('button', { type: 'submit', class: 'btn cbi-button' }, '搜索'),
                    exportButton, clearButton
                ]),
                list
            ])
        );
        return load();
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
        const coverage = E('div');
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
                    policy.mode === 'record' ? '记录访问和流量。时段和分类名单保留为草稿。' :
                    !live.can_enforce ? live.reason :
                    policy.paused ? '暂停期间禁止通过路由器上网。' : '只在允许时段内通过路由器上网。'),
                policy?.note ? E('p', { class: 'fa-device-note' }, policy.note) : '',
                windows.length ? E('ul', { class: 'fa-windows' }, windows) : '',
                policy?.categories ? E('p', { class: 'fa-muted' }, categoryStatus(policy, live)) : '',
                policy?.categories ? E('button', {
                    type: 'button', class: 'btn cbi-button', click: () => this.showCategorySetup()
                }, 'OpenClash 接入说明') : '',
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
            ]), coverage])
        ]);
        const filter = E('input', {
            type: 'search', class: 'cbi-input-text', placeholder: '域名、IP、应用或分类'
        });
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
                if (result.coverage) {
                    const { matched, candidate, unknown } = result.coverage;
                    const percent = (value, sum) => (100 * value / sum).toFixed(1) + '%';
                    const line = (direction, label) => {
                        const sum = matched[direction] + candidate[direction] + unknown[direction];
                        return E('li', sum ? label + ' · 连接匹配 ' + percent(matched[direction], sum) +
                            ' · 候选 ' + percent(candidate[direction], sum) +
                            ' · 未识别 ' + percent(unknown[direction], sum) : label + ' · 暂无采样');
                    };
                    coverage.replaceChildren(E('p', '所选日期的域名覆盖率'), E('ul', { class: 'fa-windows' }, [
                        line('upload', '上行'), line('download', '下行')
                    ]));
                }
                const pagination = pageActions(page, pageCount, result.total, load);
                const rows = result.rows.map(row =>
                    E('tr', { class: 'tr' }, [
                        E('td', { class: 'td' }, row.dns?.length ? [
                            row.dns.join('、'),
                            E('small', { class: 'fa-domain-source' }, row.dns.length > 1 ? 'DNS · 多个候选' : 'DNS 候选')
                        ] : row.domain ? [
                            row.domain,
                            E('small', { class: 'fa-domain-source' }, row.inferred ? '可能域名 · 端口关联' : '连接匹配')
                        ] : row.history?.length ? [
                            row.history.map(item => item.domain).join('、'),
                            E('small', { class: 'fa-domain-source' }, [
                                '历史域名候选',
                                row.history_total > row.history.length ? [' · ', E('a', {
                                    href: '#view=mappings&query=' + encodeURIComponent(row.address)
                                }, '查看全部 ' + row.history_total + ' 个')] : ''
                            ])
                        ] : '域名未识别'),
                        td(row.address === 'other' ? '旧版合并记录' : row.address),
                        td(row.last_access ? new Date(row.last_access * 1000).toLocaleString() : '—'),
                        E('td', { class: 'td' }, [
                            row.group || row.app_hint || '—',
                            row.subscribed || row.app_hint ? E('small', { class: 'fa-domain-source' },
                                row.app_hint?.startsWith('GeoIP ') ? 'IP 地区' : row.app_hint ? '应用候选' : '订阅规则') : ''
                        ]),
                        E('td', { class: 'td' }, row.categories?.length ? [
                            row.categories.join('、'),
                            row.inferred || !row.domain ? E('small', { class: 'fa-domain-source' }, '分类候选') : ''
                        ] : '—'),
                        td(size(row.upload)), td(size(row.download)),
                        E('td', { class: 'td' }, row.domain && !row.inferred ? E('button', {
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
                    rows.length ? table(['域名', '目标 IP', '最后访问', '应用分组', '分类', '上行', '下行', '操作'], rows) : E('p', '没有匹配的访问记录。'),
                    pagination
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
                        E('label', ['查看 ', datesInput]),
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
        const field = E('input', { class: 'cbi-input-text', maxlength: 60, value: row.subscribed ? '' : row.group || '' });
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

    showCategorySetup() {
        ui.showModal('OpenClash 分类名单接入', [
            E('p', '在 OpenClash 的自定义覆写脚本中加入下面一行，然后应用 OpenClash 配置。此后插件会在允许时段内自动更新分类名单。'),
            E('textarea', { class: 'cbi-input-text', readonly: '', rows: '3', 'aria-label': 'OpenClash 覆写命令' },
                '[ ! -x /usr/libexec/family-access-openclash ] || /usr/libexec/family-access-openclash "$1"'),
            E('p', '如果曾手动导入设备的分类规则，请在 OpenClash 删除那些规则。'),
            E('p', { class: 'alert-message warning' }, '分类规则只覆盖 OpenClash 接管的连接。已验证的 OpenClash TUN 配置可在允许时段内接管受管设备的大陆 IPv4 流量。其他直连例外和未接管的 IPv6 仍会绕过。白名单可能影响应用登录、消息推送和系统更新。'),
            E('div', { class: 'right cbi-page-actions' }, [
                E('button', { type: 'button', class: 'btn', click: () => ui.hideModal() }, '关闭')
            ])
        ]);
    },

    settingsForm(policy, live, enrolled, close) {
        const id = E('input', { class: 'cbi-input-text', value: policy.id, readonly: policy.id ? '' : null });
        const name = E('input', { class: 'cbi-input-text', value: policy.name, maxlength: 120 });
        const note = E('input', { type: 'text', class: 'cbi-input-text', name: 'device-note', value: policy.note || '' });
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
        const savedCategories = policy.categories || {};
        const definitions = this.overview?.categories || [];
        const categoryFields = definitions.map(category => {
            const field = E('select', { class: 'cbi-input-select', name: 'category-' + category.id }, [
                E('option', { value: '' }, '未列入'),
                E('option', { value: 'allow' }, '加入白名单'),
                E('option', { value: 'deny' }, '加入黑名单')
            ]);
            field.value = (savedCategories.allow || []).includes(category.id) ? 'allow' :
                (savedCategories.deny || []).includes(category.id) ? 'deny' : '';
            return { category, field };
        });
        const addresses = E('input', {
            class: 'cbi-input-text', name: 'category-addresses',
            value: (savedCategories.addresses || []).join(', '),
            placeholder: '例如 192.0.2.15'
        });
        const categorySettings = definitions.length ? E('details', { open: policy.categories ? '' : null }, [
            E('summary', '分类规则'),
            E('p', { class: 'fa-muted' }, '分类名单只在允许时段内执行，黑名单优先。配置白名单后，只允许所选分类。'),
            ...categoryFields.map(({ category, field }) => E('label', [category.name, field])),
            E('p', { class: 'fa-muted' }, [
                'OpenClash 的分类名单按来源 IP 匹配。按 MAC 纳管时，请先在「',
                E('a', { href: L.url('admin', 'network', 'dhcp'), target: '_blank', rel: 'noopener noreferrer' }, '网络 → DHCP/DNS'),
                ' → 静态租约」为该 MAC 保留固定 IP，再填入下方。'
            ]),
            E('label', ['MAC 纳管设备的固定 IP（可用逗号分隔）', addresses])
        ]) : '';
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
                record: '记录访问和流量。保存的时段和分类名单供以后使用。',
                schedule: '至少添加一个允许时段。时段内检查分类名单，其余时间禁止上网。',
                pause: '暂停后限制设备通过路由器上网，已保存的时段和分类名单会保留。'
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
                id: id.value.trim(), name: name.value.trim(), note: note.value.trim(), mode: collecting ? 'record' : 'enforce',
                paused: mode.value === 'pause', windows: draftWindows
            };
            if (categoryFields.length) {
                const chosen = action => categoryFields.filter(item => item.field.value === action).map(item => item.category.id);
                draft.categories = {
                    allow: chosen('allow'), deny: chosen('deny'),
                    addresses: addresses.value.split(/[，,\\s]+/).filter(Boolean)
                };
            } else if (policy.categories) {
                draft.categories = policy.categories;
            }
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
            E('label', ['设备备注（可选）', note]),
            E('label', ['上网方式', mode]),
            disableEnforcement ? E('p', { class: 'fa-muted' }, live.reason || '规则执行暂不可用。') : '',
            guidance, schedule, categorySettings, formError,
            E('div', { class: 'fa-form-actions' }, [
                E('button', { type: 'submit', class: 'btn cbi-button cbi-button-positive' }, '保存'),
                E('button', { type: 'button', class: 'btn cbi-button', click: close }, '取消'),
                enrolled ? E('button', { type: 'button', class: 'btn cbi-button cbi-button-negative', click: () => save(true) }, '解除纳管') : ''
            ])
        ]);
    }
});
