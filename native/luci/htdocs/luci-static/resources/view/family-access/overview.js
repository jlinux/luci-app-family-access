'use strict';
'require view';
'require rpc';
'require ui';

const status = rpc.declare({ object: 'family-access', method: 'status' });
const targets = rpc.declare({ object: 'family-access', method: 'targets', params: ['id', 'day'] });
const change = rpc.declare({ object: 'family-access', method: 'change', params: ['rule', 'remove'] });
const weekdays = ['周日', '周一', '周二', '周三', '周四', '周五', '周六'];
const exampleWindow = () => ({ days: [0, 1, 2, 3, 4, 5, 6], start: '18:30', end: '20:00' });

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
    return E('div', { style: 'overflow:auto' }, E('table', { class: 'table' }, [
        E('thead', E('tr', { class: 'tr table-titles' }, head.map(label => E('th', { class: 'th' }, label)))),
        E('tbody', rows)
    ]));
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
        this.show(response);
        return E('div', [E('h2', '家庭上网管理'), this.panel]);
    },

    async refresh() {
        try {
            this.show(await status());
        } catch (error) {
            ui.addNotification(null, E('p', error.message), 'error');
        }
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
            let mode = '未纳管';
            if (policy)
                mode = policy.mode === 'record' ? '仅记录' : !live.can_enforce ? '仅记录 · 执行条件不足' :
                    (live.active || []).includes(id) ? '时段规则阻断中' : '执行规则';
            return E('tr', { class: 'tr' }, [
                td(name), td(device?.ips?.join('，') || id), td(device?.online ? '在线' : '最近出现'),
                td(mode), E('td', { class: 'td' }, E('button', {
                    type: 'button', class: 'btn cbi-button cbi-button-action',
                    click: () => this.edit(policy || { id, name, mode: 'record', paused: false, windows: [] }, live, Boolean(policy))
                }, policy ? '设置' : '纳管'))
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
                        click: () => this.showTargets(id, day.date, name)
                    }, '访问目标'))
                ]));
            }
        }
        this.panel.appendChild(E('p', '采集接口 ' + (live.lan || '等待启动') + '　更新 ' + (live.updated || '—')));
        if (live.reason || live.issue)
            this.panel.appendChild(E('p', { class: 'alert-message warning' }, live.issue || live.reason));
        this.panel.appendChild(E('div', { class: 'cbi-section' }, [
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
        this.panel.appendChild(E('div', { class: 'cbi-section' }, [
            E('h3', '近 7 天设备流量'),
            E('p', '统计来自可见连接样本。短连接和加速路径的统计覆盖可能不完整。'),
            history.length ? table(['日期', '设备', '上行', '下行', '记录'], history) : E('p', '等待纳管设备产生可采集的流量。')
        ]));
    },

    async showTargets(id, date, name) {
        try {
            const result = await targets(id, date);
            if (!result.ok)
                throw new Error(result.error || '访问记录读取失败');
            const rows = Object.entries(result.targets || {})
                .sort(([, a], [, b]) => (b.upload + b.download) - (a.upload + a.download))
                .map(([target, bytes]) => E('tr', { class: 'tr' }, [
                    td(target === 'other' ? '其余访问目标' : target),
                    td(size(bytes.upload)), td(size(bytes.download))
                ]));
            ui.showModal(name + ' · ' + date, [
                rows.length ? table(['目标地址', '上行', '下行'], rows) : E('p', '此日期没有目标记录。'),
                E('div', { class: 'right cbi-page-actions' }, E('button', {
                    type: 'button', class: 'btn', click: () => ui.hideModal()
                }, '关闭'))
            ]);
        } catch (error) {
            ui.addNotification(null, E('p', error.message), 'error');
        }
    },

    edit(policy, live, enrolled = false) {
        const id = E('input', { class: 'cbi-input-text', value: policy.id, readonly: policy.id ? '' : null, required: '' });
        const name = E('input', { class: 'cbi-input-text', value: policy.name, required: '', maxlength: 120 });
        const mode = E('select', { class: 'cbi-input-select' }, [
            E('option', { value: 'record' }, '仅记录'),
            E('option', { value: 'enforce', disabled: live.can_enforce ? null : '' }, '执行规则')
        ]);
        mode.value = live.can_enforce ? policy.mode : 'record';
        const paused = E('input', { type: 'checkbox', checked: policy.paused ? '' : null });
        const windows = E('div');
        function addWindow(value) {
            const start = E('input', { type: 'time', value: value.start, required: '' });
            const end = E('input', { type: 'time', value: value.end, required: '' });
            const days = weekdays.map((label, day) => {
                const field = E('input', { type: 'checkbox', checked: value.days.includes(day) ? '' : null });
                return { day, field, label: E('label', [field, ' ' + label + ' ']) };
            });
            const row = E('div', { style: 'margin-bottom:.8em' }, [
                E('div', [E('label', ['开始 ', start]), ' ', E('label', ['结束 ', end])]),
                E('div', days.map(item => item.label)),
                E('button', { type: 'button', class: 'btn cbi-button', click: () => row.remove() }, '删除时段')
            ]);
            row.readWindow = () => ({ start: start.value, end: end.value, days: days.filter(day => day.field.checked).map(day => day.day) });
            windows.appendChild(row);
        }
        const saved = policy.windows || [];
        for (const value of saved.length ? saved : [exampleWindow()])
            addWindow(value);

        const save = async remove => {
            const draft = {
                id: id.value.trim(), name: name.value.trim(), mode: mode.value, paused: paused.checked,
                windows: Array.from(windows.children, row => row.readWindow())
            };
            try {
                const result = await change(JSON.stringify(remove ? policy : draft), remove);
                if (!result.ok)
                    throw new Error(result.error || '保存失败');
                ui.hideModal();
                await this.refresh();
            } catch (error) {
                ui.addNotification(null, E('p', error.message), 'error');
            }
        };
        ui.showModal('设备设置', [
            E('p', E('label', ['MAC 或固定 IP ', id])),
            E('p', E('label', ['名称 ', name])),
            E('p', E('label', ['纳管模式 ', mode])),
            live.can_enforce ? '' : E('p', live.reason || '执行条件暂不可用。'),
            E('p', E('label', [paused, ' 执行规则时暂停上网'])),
            E('div', [E('h4', '每周允许时段'), windows,
                E('button', { type: 'button', class: 'btn cbi-button', click: () => addWindow(exampleWindow()) }, '添加时段')]),
            E('div', { class: 'right cbi-page-actions' }, [
                E('button', { type: 'button', class: 'btn', click: () => ui.hideModal() }, '取消'), ' ',
                enrolled ?
                    E('button', { type: 'button', class: 'btn cbi-button-negative', click: () => save(true) }, '解除纳管') : '',
                ' ', E('button', { type: 'button', class: 'btn cbi-button-positive', click: () => save(false) }, '保存')
            ])
        ]);
    }
});
