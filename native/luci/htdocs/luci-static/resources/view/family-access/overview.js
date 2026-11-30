'use strict';
'require view';
'require rpc';
'require ui';

const status = rpc.declare({ object: 'family-access', method: 'status' });
const stylesheetVersion = '';
const observedSources = rpc.declare({ object: 'family-access', method: 'observed_sources', params: ['id', 'day', 'filter', 'page', 'query'] });
const observeChange = rpc.declare({ object: 'family-access', method: 'observe_change', params: ['id', 'enabled'] });
const categoryEditParams = ['device', 'day', 'category', 'name', 'domain', 'action', 'address', 'remove', 'suffix', 'manual', 'from_category', 'from_domain', 'from_suffix', 'revision'];
const categoryPreview = rpc.declare({ object: 'family-access', method: 'category_preview', params: categoryEditParams });
const categoryEdit = rpc.declare({ object: 'family-access', method: 'category_edit', params: categoryEditParams });
const sharedCategoryDenyChange = rpc.declare({ object: 'family-access', method: 'shared_category_deny_change', params: ['categories', 'revision'] });
const targets = rpc.declare({ object: 'family-access', method: 'targets', params: ['id', 'day', 'page', 'query', 'grouped', 'target_group'] });
const mappings = rpc.declare({ object: 'family-access', method: 'mappings', params: ['page', 'query'] });
const exportMappings = rpc.declare({ object: 'family-access', method: 'mapping_export', params: ['after'] });
const clearMappings = rpc.declare({ object: 'family-access', method: 'mapping_clear' });
const subscriptions = rpc.declare({ object: 'family-access', method: 'subscriptions', params: ['page', 'query'] });
const changeSubscription = rpc.declare({ object: 'family-access', method: 'subscription_change', params: ['id', 'action'] });
const groupDomain = rpc.declare({ object: 'family-access', method: 'group', params: ['domain', 'group'] });
const change = rpc.declare({ object: 'family-access', method: 'change', params: ['rule', 'remove', 'revision'] });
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

const scheduleLabels = {
    block: '禁止上网', allow: '仅白名单可访问', deny: '按黑名单限制', open: '正常上网',
    outside: '时段外 · 已限制上网', pause: '已暂停上网'
};

function policyStatus(policy, live) {
    if (!policy)
        return '未纳管';
    if (policy.mode === 'record')
        return '仅记录';
    if (!live.can_enforce)
        return '执行规则 · 暂停执行';
    const current = live.schedule_status?.[policy.id];
    if (current?.issue)
        return '名单待确认 · 暂时限制上网';
    if (scheduleLabels[current?.action])
        return scheduleLabels[current.action];
    if ((live.active || []).includes(policy.id))
        return policy.paused ? '已暂停上网' : '时段外 · 已限制上网';
    return '允许上网 · 时段规则已启用';
}

function categoryStatus(policy, live) {
    if (policy.mode === 'record')
        return '分类名单已保存为草稿。';
    if (live.schedule_status?.[policy.id]?.issue)
        return live.schedule_status[policy.id].issue;
    if (policy.paused || (live.active || []).includes(policy.id))
        return '当前禁止上网，分类名单待用。';
    if (!live.can_enforce)
        return '时段暂停执行，分类名单待用。';
    const active = (live.category_active || []).includes(policy.id);
    const addressIssue = (live.category_address || []).includes(policy.id);
    if (active)
        return live.category_issue || (addressIssue ? '分类名单已对匹配的固定 IP 生效，请核对其余地址。' : '分类名单已生效。');
    if (addressIssue)
        return '尚未确认分类名单适用的设备 IP。';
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
            E('link', { rel: 'stylesheet', href: L.resource('family-access/overview.css') + stylesheetVersion }),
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
        if (this.overview.ok && route.get('view') === 'category-domains')
            return this.panel.replaceChildren(
                E('nav', { class: 'fa-toolbar', 'aria-label': '分类域名页面' }, [
                    E('a', { class: 'fa-back', href: '#' }, '← 设备列表')
                ]),
                this.categoryDomainPanel()
            );
        if (this.overview.ok && (route.get('view') === 'mappings' || route.get('day') === 'mappings'))
            return this.showMappings(route.get('query') || '');
        if (id && this.overview.ok)
            return this.showDevice(id, route.get('day'), route.get('tab'));
        return this.show(this.overview);
    },

    openDevice(id, day, tab) {
        const route = new URLSearchParams({ device: id });
        if (day)
            route.set('day', day);
        if (tab)
            route.set('tab', tab);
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
                E('a', { class: 'btn cbi-button', href: '#view=category-domains' }, '分类域名'),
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

    showDevice(id, requestedDay, tab) {
        const response = this.overview;
        const live = response.state;
        const matching = (response.usage || []).filter(day => Object.hasOwn(day.devices || {}, id)).reverse();
        const today = (live.updated || '').slice(0, 10);
        const dates = Array.from(new Set([today, ...matching.map(day => day.date)].filter(Boolean))).sort().reverse();
        const date = dates.includes(requestedDay) ? requestedDay : dates[0];
        const device = (live.devices || []).find(item => item.id === id);
        const policy = (response.policies || []).find(item => item.id === id);
        const windowActions = policy?.windows?.some(item => item.action);
        const sharedCategories = !windowActions && policy?.mode === 'enforce' && policy.windows?.length && response.shared_category_deny?.length;
        const hasCategoryRules = Boolean(policy?.categories || sharedCategories || policy?.windows?.some(item => item.allow?.length || item.deny?.length));
        const nextSwitch = live.schedule_status?.[id]?.switch;
        const name = policy?.name || device?.name || id;
        const showingSources = Boolean(policy && tab === 'sources');
        const showingCategories = Boolean(policy && tab === 'category-domains');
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
        datesInput.addEventListener('change', () => this.openDevice(id, datesInput.value, showingSources ? 'sources' : ''));
        const windows = (policy?.windows || []).map(item => E('li', [
            E('span', item.days.length === 7 ? '每天' : item.days.map(day => weekdays[day]).join('、')),
            E('strong', item.start + '–' + item.end + (item.action ? ' · ' + scheduleLabels[item.action] : ''))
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
                nextSwitch && live.can_enforce ? E('p', { class: 'fa-muted' }, '路由器时钟 · 下次切换 ' + nextSwitch.slice(0, 16).replace('T', ' ')) : '',
                hasCategoryRules ? E('p', { class: 'fa-muted' }, categoryStatus(policy, live)) : '',
                hasCategoryRules ? E('button', {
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
        const load = async (page = 0, group = null, returnPage = 0) => {
            const number = ++request;
            try {
                const result = await targets(id, date, page, group ? '' : query, !group, group?.key || '');
                if (number !== request)
                    return;
                if (!result.ok)
                    throw new Error(result.error || '访问记录读取失败');
                const pageCount = Math.max(1, Math.ceil(result.total / result.page_size));
                if (page >= pageCount) {
                    await load(pageCount - 1, group, returnPage);
                    return;
                }
                if (!group && !query)
                    targetCount.textContent = String(result.total);
                if (!group && result.coverage) {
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
                const pagination = pageActions(page, pageCount, result.total, next => load(next, group, returnPage));
                const groupRows = (result.groups || []).map(item => {
                    const evidence = [['matched', '连接匹配'], ['candidate', '域名候选'], ['unknown', '未识别']]
                        .filter(([key]) => item.coverage[key].upload || item.coverage[key].download)
                        .map(([, label]) => label).join('、');
                    return E('tr', { class: 'tr' }, [
                        E('td', { class: 'td' }, [
                            E('button', { type: 'button', class: 'btn', click: () => load(0, item, page) },
                                item.name === 'other' ? '旧版合并记录' : item.name),
                            evidence ? E('small', { class: 'fa-domain-source' }, evidence) : ''
                        ]),
                        td(item.name === 'other' ? '—' : item.address_count),
                        td(item.last_access ? new Date(item.last_access * 1000).toLocaleString() : '—'),
                        td(size(item.upload)), td(size(item.download))
                    ]);
                });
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
                                await load(page, group, returnPage);
                            })
                        }, '归组') : '—')
                    ]));
                const apps = result.apps.map(app => E('tr', { class: 'tr' },
                    [td(app.group), td(size(app.upload)), td(size(app.download))]));
                list.replaceChildren(
                    ...(group ? [E('div', { class: 'fa-toolbar' }, [
                        E('button', { type: 'button', class: 'btn', click: () => load(returnPage) }, '返回汇总'),
                        E('h4', group.name === 'other' ? '旧版合并记录' : group.name)
                    ])] : []),
                    ...(!group && apps.length ? [E('h4', '按应用汇总'), table(['应用分组', '上行', '下行'], apps)] : []),
                    groupRows.length ? table(['站点或 IP', 'IP 数', '最后访问', '上行', '下行'], groupRows) :
                        rows.length ? table(['域名', '目标 IP', '最后访问', '应用分组', '分类', '上行', '下行', '操作'], rows) :
                            E('p', '没有匹配的访问记录。'),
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
                (showingSources || showingCategories) ? '' : E('div', { class: 'fa-metric' }, [E('dt', '访问目标'), targetCount])
            ]),
            policy ? E('nav', { class: 'fa-device-tabs', 'aria-label': '设备详情' }, [
                this.deviceTab(id, date, '', '访问目标', !showingSources && !showingCategories),
                this.deviceTab(id, date, 'sources', '放行来源', showingSources),
                this.deviceTab(id, date, 'category-domains', '分类域名', showingCategories)
            ]) : '',
            E('div', { class: 'fa-columns' }, [
                showingCategories ? this.categoryDomainPanel() : showingSources ? this.sourcePanel(policy, date, datesInput) : section('访问目标', [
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
        if (!showingSources && !showingCategories)
            return date ? load() : list.replaceChildren(E('p', '等待采集服务启动。'));
    },

    deviceTab(id, day, tab, label, selected) {
        const route = new URLSearchParams({ device: id });
        if (day)
            route.set('day', day);
        if (tab)
            route.set('tab', tab);
        return E('a', { href: '#' + route, 'aria-current': selected ? 'page' : null }, label);
    },

    sourcePanel(policy, date, datesInput) {
        const list = E('div', { 'aria-live': 'polite' });
        const filter = E('select', { class: 'cbi-input-select', 'aria-label': '来源筛选' }, [
            E('option', { value: 'pending' }, '未覆盖与待确认'),
            E('option', { value: 'uncovered' }, '未被名单覆盖'),
            E('option', { value: 'all' }, '全部观察来源'),
            E('option', { value: 'video' }, '视频与候选')
        ]);
        const search = E('input', { type: 'search', class: 'cbi-input-text', 'aria-label': '搜索放行来源', placeholder: '域名、服务或 IP' });
        let query = '';
        const toggle = E('button', { type: 'button', class: 'btn cbi-button', click: async event => {
            const button = event.currentTarget;
            button.disabled = true;
            try {
                const reply = await observeChange(policy.id, !policy.observe_sources);
                if (!reply.ok)
                    throw new Error(reply.error);
                await this.refresh();
            } catch (error) {
                ui.addNotification(null, E('p', error.message), 'error');
                button.disabled = false;
            }
        } }, policy.observe_sources ? '停止观察' : '开启观察');
        const load = async (page = 0) => {
            if (!date) {
                list.replaceChildren(E('p', '等待采集服务启动。'));
                return;
            }
            list.replaceChildren(E('p', '正在读取来源…'));
            try {
                const reply = await observedSources(policy.id, date, filter.value, page, query);
                if (!reply.ok)
                    throw new Error(reply.error);
                const rows = reply.rows.map(row => {
                    const details = E('details', [E('summary', row.name),
                        row.services?.length ? E('p', '服务 ' + row.services.join('、')) : '',
                        row.current_categories?.length ? E('p', '本地归类 ' + row.current_categories.join('、')) : '', E('ul', [
                        ...(row.domains || []).map(domain => E('li', [domain, ' ',
                            E('button', { type: 'button', class: 'btn', click: () =>
                                this.selectSourceCategory(policy, date, domain, row.site_domains?.[domain]) }, '加入分类')])),
                        ...(row.candidates || []).map(domain => E('li', domain + ' · 域名候选')),
                        ...(row.ips || []).map(ip => E('li', ip))
                    ]), E('small', '首次 ' + new Date(row.first * 1000).toLocaleTimeString() +
                        ' · 最近 ' + new Date(row.last * 1000).toLocaleTimeString())]);
                    const candidate = row.video_candidate || (row.download >= 4 * 1024 * 1024 && row.last - row.first >= 12);
                    const evidence = [
                        row.video ? '视频' : candidate ? '视频候选' : '',
                        row.proxy_download ? '观察到 OpenClash 下载 ' + size(row.proxy_download) : '',
                        row.download > (row.proxy_download || 0) ? '部分路径待确认' : ''
                    ].filter(Boolean).join(' · ');
                    return E('tr', { class: 'tr' }, [
                        E('td', { class: 'td' }, details),
                        td(evidence || '路径待确认'),
                        td(row.connections),
                        td(size(row.download)),
                        td([
                            row.uncovered ? '未覆盖 ' + size(row.uncovered) : '',
                            row.allow_listed ? '归属白名单 ' + size(row.allow_listed) : '',
                            row.deny_listed ? '归属黑名单 ' + size(row.deny_listed) : '',
                            row.uncertain ? '待确认 ' + size(row.uncertain) : ''
                        ].filter(Boolean).join(' · '))
                    ]);
                });
                list.replaceChildren(
                    rows.length ? table(['来源', '观察依据', '连接数', '下载量', '采样时名单'], rows) :
                        E('p', '所选日期和筛选项下暂时没有记录。'),
                    reply.total > reply.page_size ? pageActions(page, Math.ceil(reply.total / reply.page_size), reply.total, load) : '',
                    reply.history_matches?.length ? E('div', [
                        E('h4', '访问目标中的关联记录'),
                        E('ul', reply.history_matches.map(item => E('li',
                            item.matched_domain + ' · ' +
                            ({ connection: '连接匹配', dns: 'DNS 候选', port: '端口关联候选', history: '历史域名候选' })[item.evidence] +
                            ' · ' + item.address + ' · 目标下行 ' + size(item.download))))
                    ]) : ''
                );
            } catch (error) {
                list.replaceChildren(E('p', error.message));
            }
        };
        filter.addEventListener('change', () => load());
        const panel = section('放行来源', [
            E('form', { class: 'fa-filters', submit: event => {
                event.preventDefault();
                query = search.value.trim().toLowerCase();
                if (query)
                    filter.value = 'all';
                return load();
            } }, [E('label', ['查看 ', datesInput]), E('label', ['筛选 ', filter]), search,
                E('button', { type: 'submit', class: 'btn' }, '搜索'), toggle]),
            E('p', { class: 'fa-muted' }, policy.observe_sources ? '按站点域名汇总，按下载量排序。' : '观察已停止，可查看此前的汇总。'),
            list
        ]);
        load();
        return panel;
    },

    categoryDomainPanel() {
        const shared = this.overview.shared_category_deny || [];
        const sharedNames = (this.overview.categories || []).filter(item => shared.includes(item.id)).map(item => item.name);
        const rows = [];
        for (const category of this.overview.categories || []) {
            const local = (this.overview.local_categories || {})[category.id];
            for (const [domain, suffix] of [
                ...(local?.domains || []).map(value => [value, false]),
                ...(local?.domain_suffixes || []).map(value => [value, true])
            ]) {
                const entry = { category: category.id, domain, suffix };
                rows.push(E('tr', { class: 'tr' }, [
                    td(domain), td(suffix ? '含子域名' : '精确匹配'), td(category.name),
                    E('td', { class: 'td' }, [
                        E('button', { type: 'button', class: 'btn', click: () => this.editCategoryDomain(entry) }, '编辑'), ' ',
                        E('button', { type: 'button', class: 'btn', click: () => this.previewSourceCategory(
                            ['', '', category.id, '', domain, '', '', true, suffix, true, '', '', false, '']
                        ) }, '删除')
                    ])
                ]));
            }
        }
        return section('分类域名', [
            E('div', { class: 'fa-toolbar' }, [
                E('strong', '所有按时段管理的设备'),
                E('span', sharedNames.length ? sharedNames.join('、') : '未启用共享黑名单'),
                E('button', { type: 'button', class: 'btn cbi-button', click: () => this.editSharedCategoryDeny() }, '设置共享黑名单')
            ]),
            E('button', { type: 'button', class: 'btn cbi-button cbi-button-action', click: () => this.editCategoryDomain() }, '添加域名'),
            rows.length ? table(['域名', '范围', '分类', '操作'], rows) : E('p', '暂无本地分类域名。')
        ]);
    },

    editSharedCategoryDeny() {
        const { categories, revision, shared_category_deny: shared } = this.overview;
        const options = (categories || []).map(category => ({
            id: category.id,
            name: category.name,
            field: E('input', { type: 'checkbox', checked: shared?.includes(category.id) ? '' : null })
        }));
        const save = async event => {
            const button = event.currentTarget;
            button.disabled = true;
            try {
                const ids = options.filter(option => option.field.checked).map(option => option.id);
                const result = await sharedCategoryDenyChange(JSON.stringify(ids), revision);
                if (!result.ok)
                    throw new Error(result.error);
                ui.hideModal();
                await this.refresh();
            } catch (error) {
                ui.addNotification(null, E('p', error.message), 'error');
                button.disabled = false;
            }
        };
        ui.showModal('共享黑名单', [
            E('p', '所选分类适用于现有和以后纳管的时段设备，在各自的允许上网时段内执行。共享黑名单优先于设备白名单。'),
            E('ul', options.map(({ name, field }) => E('li', [E('label', [field, ' ', name])]))),
            E('div', { class: 'right cbi-page-actions' }, [
                E('button', { type: 'button', class: 'btn', click: () => ui.hideModal() }, '取消'),
                E('button', { type: 'button', class: 'btn cbi-button-positive', click: save }, '保存共享黑名单')
            ])
        ]);
    },

    editCategoryDomain(entry) {
        const domain = E('input', { class: 'cbi-input-text', 'aria-label': '域名', maxlength: 253, value: entry?.domain || '' });
        const scope = E('select', { class: 'cbi-input-select', 'aria-label': '域名范围' }, [
            E('option', { value: 'exact' }, '精确匹配'),
            E('option', { value: 'suffix' }, '站点域名及其子域名')
        ]);
        scope.value = entry?.suffix ? 'suffix' : 'exact';
        const category = E('select', { class: 'cbi-input-select', 'aria-label': '分类' }, [
            E('option', { value: '' }, '新建分类'),
            ...(this.overview.categories || []).map(item => E('option', { value: item.id }, item.name))
        ]);
        category.value = entry?.category || 'video';
        const name = E('input', { class: 'cbi-input-text', maxlength: 60 });
        const nameField = E('label', { hidden: category.value ? '' : null }, ['新分类名称 ', name]);
        category.addEventListener('change', () => { nameField.hidden = Boolean(category.value); });
        ui.showModal(entry ? '编辑分类域名' : '添加分类域名', [
            E('label', ['域名 ', domain]), E('label', ['域名范围 ', scope]), E('label', ['分类 ', category]), nameField,
            E('div', { class: 'right cbi-page-actions' }, [
                E('button', { type: 'button', class: 'btn', click: () => ui.hideModal() }, '取消'),
                E('button', { type: 'button', class: 'btn cbi-button-positive', click: () => this.previewSourceCategory(
                    ['', '', category.value, name.value, domain.value, '', '', false, scope.value === 'suffix',
                        true, entry?.category || '', entry?.domain || '', Boolean(entry?.suffix), '']
                ) }, '预览影响')
            ])
        ]);
    },

    selectSourceCategory(policy, date, domain, site) {
        const shared = this.overview.shared_category_deny || [];
        const category = E('select', { class: 'cbi-input-select', 'aria-label': '分类' }, [
            E('option', { value: '' }, '新建分类'),
            ...(this.overview.categories || []).map(item => E('option', { value: item.id },
                item.name + (shared.includes(item.id) ? ' · 共享黑名单' : '')))
        ]);
        const scope = E('select', { class: 'cbi-input-select', 'aria-label': '域名范围' }, [
            site ? E('option', { value: 'suffix' }, site + ' 及其子域名') : '',
            E('option', { value: 'exact' }, '仅 ' + domain)
        ]);
        scope.value = site ? 'suffix' : 'exact';
        const name = E('input', { class: 'cbi-input-text', maxlength: 60 });
        const nameField = E('label', ['新分类名称 ', name]);
        category.addEventListener('change', () => { nameField.hidden = Boolean(category.value); });
        ui.showModal('域名加入分类', [
            E('label', ['域名范围 ', scope]), E('label', ['分类 ', category]), nameField,
            E('div', { class: 'right cbi-page-actions' }, [
                E('button', { type: 'button', class: 'btn', click: () => ui.hideModal() }, '取消'),
                E('button', { type: 'button', class: 'btn cbi-button-positive', click: () =>
                    this.previewSourceCategory([policy.id, date, category.value, name.value, domain, '', '', false, scope.value === 'suffix', false, '', '', false, '']) }, '预览影响')
            ])
        ]);
    },

    async previewSourceCategory(args) {
        try {
            const result = await categoryPreview(...args);
            if (!result.ok)
                throw new Error(result.error);
            const save = async event => {
                const button = event.currentTarget;
                button.disabled = true;
                try {
                    const update = await categoryEdit(...args.slice(0, -1), result.revision);
                    if (!update.ok)
                        throw new Error(update.error);
                    ui.hideModal();
                    await this.refresh();
                } catch (error) {
                    ui.addNotification(null, E('p', error.message), 'error');
                    button.disabled = false;
                }
            };
            ui.showModal(args[7] ? '确认撤回归类' : '确认域名归类', [
                E('p', (result.domain || args[4]) + (args[8] ? ' 及其子域名' : ' · 精确匹配') + ' · ' + result.name),
                result.shared_blacklist ? E('p', args[7] ? '将从所有按时段管理设备使用的共享黑名单中移除该域名。' :
                    '共享黑名单适用于所有按时段管理的设备。') : '',
                result.from_shared_blacklist ? E('p', '将从原来的共享黑名单分类移除该域名。') : '',
                result.affected?.length ? E('ul', result.affected.map(item => E('li',
                    item.name + ' · ' + (item.list === 'deny' ? '黑名单' : '白名单') +
                    (item.window ? ' · ' + item.window.days.map(day => weekdays[day]).join('、') + ' ' + item.window.start + '–' + item.window.end : '') +
                    (item.change === 'remove' ? ' · 移除域名' : item.change === 'replace' ? ' · 更新域名或范围' : '') +
                    (item.mode === 'enforce' ? ' · 允许时段内执行' : ' · 保留设置') +
                    (item.first_allowed ? ' · 首个白名单项目，其他未获允许的来源将被拒绝' : '') +
                    (item.empty_whitelist ? ' · 白名单将没有可放行的域名' : '')))) : E('p', '当前没有受影响的设备。'),
                E('div', { class: 'right cbi-page-actions' }, [
                    E('button', { type: 'button', class: 'btn', click: () => ui.hideModal() }, '取消'),
                    E('button', { type: 'button', class: 'btn cbi-button-positive', click: save }, '确认保存')
                ])
            ]);
        } catch (error) {
            ui.addNotification(null, E('p', error.message), 'error');
        }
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
        const migration = this.overview?.schedule_migration?.[policy.id];
        let windowActions = Boolean(policy.windows?.some(item => item.action) || !policy.windows?.length && !policy.categories);
        let previewing = false;
        const formError = E('p', { class: 'fa-error', role: 'alert', hidden: '' });
        const guidance = E('p', { class: 'fa-muted' });
        const add = E('button', {
            type: 'button', class: 'btn cbi-button',
            click: () => addWindow({ ...blankWindow(), ...(windowActions ? { action: 'open' } : {}) }).focus()
        }, '添加允许时段');
        const schedule = E('div', { class: 'fa-schedule' }, [
            E('strong', '每周上网时段'), windows, add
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
            value: (policy.category_addresses || savedCategories.addresses || []).join(', '),
            placeholder: '例如 192.0.2.15'
        });
        const legacyLists = E('div', categoryFields.map(({ category, field }) => E('label', [category.name, field])));
        legacyLists.hidden = windowActions;
        const categorySettings = definitions.length ? E('details', { open: policy.categories || policy.category_addresses?.length ? '' : null }, [
            E('summary', '设备名单与地址'),
            E('p', { class: 'fa-muted' }, '分类名单只在允许时段内执行，黑名单优先。配置白名单后，只允许所选分类。'),
            legacyLists,
            E('p', { class: 'fa-muted' }, [
                'OpenClash 的分类名单按来源 IP 匹配。按 MAC 纳管时，请先在「',
                E('a', { href: L.url('admin', 'network', 'dhcp'), target: '_blank', rel: 'noopener noreferrer' }, '网络 → DHCP/DNS'),
                ' → 静态租约」为该 MAC 保留固定 IP，再填入下方。'
            ]),
            E('label', ['设备固定 IP（可选，可用逗号分隔）', addresses])
        ]) : '';
        function showError(message) {
            formError.textContent = message;
            formError.hidden = !message;
        }
        function addWindow(value) {
            const start = E('input', { type: 'time', value: value.start });
            const end = E('input', { type: 'time', value: value.end });
            const days = weekdays.map((label, day) => {
                const field = E('input', {
                    type: 'checkbox', 'aria-label': label, checked: value.days.includes(day) ? '' : null
                });
                return { day, field, label: E('label', { class: 'fa-weekday', title: label }, [
                    field, E('span', { 'aria-hidden': 'true' }, label.slice(1))
                ]) };
            });
            const action = E('select', { class: 'cbi-input-select', 'aria-label': '时段上网方式' },
                ['open', 'allow', 'deny', 'block'].map(key => E('option', { value: key }, scheduleLabels[key])));
            action.value = value.action || 'open';
            const picks = definitions.map(category => {
                const allow = E('input', { type: 'checkbox', checked: value.allow?.includes(category.id) ? '' : null });
                const deny = E('input', { type: 'checkbox', checked: value.deny?.includes(category.id) ? '' : null });
                return { category, allow, deny };
            });
            const renderPicks = (list, title) => E('fieldset', { class: 'fa-slot-lists' }, [
                E('legend', title),
                E('div', { class: 'fa-category-options' }, picks.map(item =>
                    E('label', { class: 'fa-category-option' }, [item[list], E('span', [item.category.name])])))
            ]);
            const allowList = renderPicks('allow', '白名单');
            const denyList = renderPicks('deny', '黑名单');
            const updateLists = () => {
                allowList.hidden = action.value !== 'allow';
                denyList.hidden = action.value !== 'allow' && action.value !== 'deny';
            };
            action.addEventListener('change', updateLists);
            updateLists();
            const row = E('fieldset', { class: 'fa-slot' }, [
                E('div', { class: 'fa-times' }, [E('label', ['开始', start]), E('label', ['结束', end])]),
                E('div', { class: 'fa-days', role: 'group', 'aria-label': '时段适用的星期' }, days.map(item => item.label)),
                ...(windowActions ? [E('label', ['时段上网方式', action]), allowList, denyList] : []),
                E('button', { type: 'button', class: 'btn fa-remove-slot', click: () => row.remove() }, '删除时段')
            ]);
            row.readWindow = () => {
                const draft = { start: start.value, end: end.value, days: days.filter(day => day.field.checked).map(day => day.day) };
                if (windowActions) {
                    draft.action = action.value;
                    if (action.value === 'allow')
                        draft.allow = picks.filter(item => item.allow.checked).map(item => item.category.id);
                    if (action.value === 'allow' || action.value === 'deny')
                        draft.deny = picks.filter(item => item.deny.checked).map(item => item.category.id);
                }
                return draft;
            };
            windows.appendChild(row);
            return start;
        }
        const saved = policy.windows || [];
        for (const value of saved)
            addWindow(value);

        function updateMode() {
            schedule.hidden = mode.value !== 'schedule' && !previewing;
            guidance.textContent = {
                record: '记录访问和流量。保存的时段和分类名单供以后使用。',
                schedule: '给每个时段选择上网方式。时段外禁止上网，名单无法确认时暂时限制这台设备。',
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
            const draftWindows = scheduled || previewing ? Array.from(windows.children, row => row.readWindow()) : saved;
            if (!remove && (scheduled || previewing)) {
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
            if (windowActions) {
                draft.category_addresses = addresses.value.split(/[，,\s]+/).filter(Boolean);
            } else if (categoryFields.length) {
                const chosen = action => categoryFields.filter(item => item.field.value === action).map(item => item.category.id);
                draft.categories = {
                    allow: chosen('allow'), deny: chosen('deny'),
                    addresses: addresses.value.split(/[，,\\s]+/).filter(Boolean)
                };
            } else if (policy.categories) {
                draft.categories = policy.categories;
            }
            try {
                const result = await change(JSON.stringify(remove ? policy : draft), remove, this.overview?.revision);
                if (!result.ok)
                    throw new Error(result.error || '保存失败');
                close();
                await this.refresh();
            } catch (error) {
                showError(error.message);
            }
        };
        const convert = migration?.length ? E('button', { type: 'button', class: 'btn cbi-button', click: event => {
            windowActions = true;
            previewing = true;
            legacyLists.hidden = true;
            event.currentTarget.hidden = true;
            windows.replaceChildren();
            for (const value of migration)
                addWindow(value);
            updateMode();
            guidance.textContent = '正在预览旧配置迁移。保存后按当前设备的各时段执行，旧共享黑名单以分类选择带入。重叠时段请先修正。';
        } }, '预览迁移到时段规则') : '';
        return E('form', { class: 'family-access fa-settings', submit: event => {
            event.preventDefault();
            return save(false);
        } }, [
            !policy.id ? E('label', ['MAC 或固定 IP ', id]) : '',
            E('label', ['设备名称', name]),
            E('label', ['设备备注（可选）', note]),
            E('label', ['上网方式', mode]),
            disableEnforcement ? E('p', { class: 'fa-muted' }, live.reason || '规则执行暂不可用。') : '',
            guidance, convert, schedule, categorySettings, formError,
            E('div', { class: 'fa-form-actions' }, [
                E('button', { type: 'submit', class: 'btn cbi-button cbi-button-positive' }, '保存'),
                E('button', { type: 'button', class: 'btn cbi-button', click: close }, '取消'),
                enrolled ? E('button', { type: 'button', class: 'btn cbi-button cbi-button-negative', click: () => save(true) }, '解除纳管') : ''
            ])
        ]);
    }
});
