# 家庭上网管理 · LuCI Family Access

OpenWrt 的原生 LuCI 插件。安装后从路由器的 **服务 → 家庭上网管理** 进入，沿用现有 LuCI 登录。

## 0.1.4-r2 功能

- 结合 LAN 邻居表和 DHCP 租约发现设备。通过 MAC 或固定 IP 纳管。
- 默认仅记录。按设备、日期浏览最近 7 天的目标 IP、可识别域名与上下行流量，每页 50 条，可搜索及归入应用分组。
- 符合执行条件时，可设置每周联网时段、跨夜时段与暂停。仅记录模式可以保存待用时段。
- 停止服务会撤回插件自己的 nftables 表。停止续期后，已下发的阻断元素会在 15 秒内过期。卸载保留本地设置和流量历史。

流量统计来自定期采样的 conntrack 字节数。短连接和部分卸载流量可能漏计。检测到流量加速或本机代理时，0.1.4 可以在已确认的无 VLAN virtio LAN 网桥上执行时段规则。其他加速拓扑保持仅记录。插件读取同机 OpenClash 的连接接口，用协议、源与目标 IP 及端口匹配连接。浏览记录经确认后可按域名归入应用，分组用于流量汇总。HTTPS 完整 URL 和按 App 拦截尚未实现。

## 构建与安装

当前构建目标为使用 **opkg 的 OpenWrt x86/64**。需要 `luci-base`、`rpcd`、`ubus`、`uci`、`ip-full` 和 `nftables-json`。流量采集依赖可读的 `/proc/net/nf_conntrack` 和连接字节统计。

1. 在装有 Go 1.24 或更新版本、GNU tar 和 gzip 的 Linux 开发机运行下列命令。
2. 校验 `dist/SHA256SUMS`，把两个 IPK 上传到路由器的 `/tmp`。在路由器上对照发布清单校验文件哈希。
3. 在路由器运行安装预演，确认依赖及将变更的包，然后安装。LuCI「系统 → 软件包」也可以上传，顺序是后端包、界面包。

```sh
./native/build.sh dist
(cd dist && sha256sum -c SHA256SUMS)
```

在路由器执行以下命令。

```sh
opkg --noaction install /tmp/family-accessd_0.1.4-r2_x86_64.ipk \
                       /tmp/luci-app-family-access_0.1.4-r2_all.ipk
opkg install /tmp/family-accessd_0.1.4-r2_x86_64.ipk \
             /tmp/luci-app-family-access_0.1.4-r2_all.ipk
```

## 使用与撤回

1. 登录 LuCI，在「服务 → 家庭上网管理」中点「设备详情」，然后在右侧选择「纳管设备」。也可以从设备列表手工添加 MAC 或固定 IP。
2. 以「仅记录」保存。等待采集周期后刷新页面，在「近 7 天设备流量」查看总量，点「设备详情」或「访问目标」可打开设备页。左侧选择日期、搜索和翻阅明细，右侧显示流量统计、纳管状态和每周允许时段。旧版「其余访问目标」保留为旧版合并记录。
3. 设备详情的「管理配置」可选择「仅记录」「按时段上网」或「暂停上网」。「按时段上网」至少需要一个允许时段。切换模式时会保留已保存的时段。
4. 从 SSH 停止服务可撤回插件规则。需要卸载时，先移除 LuCI 界面，再移除后端。

```sh
/etc/init.d/family-accessd stop
opkg remove luci-app-family-access
opkg remove family-accessd
```

设置和流量历史位于 `/etc/family-access/`，通过 OpenWrt 的保留配置升级机制保留。0.1.0 的旧流量文件首次启动时会迁移。流量约每 10 分钟及正常停止时落盘，突然断电可能丢失上次落盘后的记录。

时段与日统计使用路由器时区。OpenWrt 配置的 IANA 时区支持夏令时。仅有 POSIX 时区时，支持固定偏移，例如 `CST-8`。界面显示路由器时间与时区，无法识别时暂缓执行规则。

基于 MAC 或 IP 的规则适用于稳定设备地址。更换设备地址，或经路由器本地服务、其他 LAN 设备代理转发，可能绕过规则。规则执行使用 nftables 的 `destroy table`，需要固件提供该语法和相应内核支持。

## 实际测试环境

| 环境 | 已验证 |
| --- | --- |
| 官方 OpenWrt **24.10.5 x86/64 rootfs**，Docker 内运行，使用 Linux 宿主内核 | `opkg` 安装与卸载、`procd` 启动、LuCI 菜单与 ACL 文件安装、`rpcd` 查询和保存仅记录设置 |
| Linux 网络命名空间与 nftables | 生成规则实装、IPv4/IPv6、既有 TCP 连接、普通设备连通、本地服务、撤回和过期 |
| Chromium | 合成数据 Demo、设备与 App 操作、模式切换及流量汇总 |

设备详情页在 OpenWrt 的 Argon 2.4.3 主题上通过桌面和移动布局验收。时段规则在 OpenClash TUN 与流量加速开启的无 VLAN virtio 网桥上有单设备实测。长期运行、硬件卸载计量和其他架构仍待验收。[公开测试记录](docs/validation/index.html)

本地可直接打开 [demo.html](demo.html)。需要局域网预览时，将环境变量 `FAMILY_ACCESS_PREVIEW_HOST` 设为开发机的局域网 IP，再运行 `node lab/preview_server.mjs 8816`。[开发与部署文档](docs/development.html)
