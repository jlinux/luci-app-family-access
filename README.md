# 家庭上网管理 · LuCI Family Access

OpenWrt 的原生 LuCI 插件。安装后从路由器的 **服务 → 家庭上网管理** 进入，沿用现有 LuCI 登录。

## 0.1.16-r2 功能

- 结合 LAN 邻居表和 DHCP 租约发现设备。通过 MAC 或固定 IP 纳管。
- 默认仅记录。按设备、日期浏览最近 7 天的目标 IP、可识别域名与上下行流量，每页 50 条，可搜索及归入应用分组。
- 符合执行条件时，可设置每周联网时段、跨夜时段与暂停。仅记录模式可以保存待用时段。
- 停止服务会撤回插件自己的 nftables 表。停止续期后，已下发的阻断元素会在 15 秒内过期。卸载保留本地设置和流量历史。

流量统计来自定期采样的 conntrack 字节数。短连接和部分卸载流量可能漏计。检测到流量加速或本机代理时，0.1.4 可以在已确认的无 VLAN virtio LAN 网桥上执行时段规则。其他加速拓扑保持仅记录。插件通过同机 OpenClash 的连接接口识别域名。协议、源与目标地址及端口都相符时显示「连接匹配」。如果接口缺少目标 IP，仅在两边都只有一条对应的 TCP 连接时显示「可能域名」。明确匹配的域名可归入应用分组，用于流量汇总。访问记录按域名和 IP 展示。

0.1.6 在 LAN 上被动读取路由器发给受管设备的 UDP DNS 应答，支持 A、AAAA 与 CNAME。DNS 解析缓存有 TTL 和大小上限。新看到的连接可标为「DNS 候选」，共享 IP 会列出多个候选。采集在旁路运行，原始报文仅在内存处理，DNS 与 OpenClash 按现有配置运行。设备详情按日期显示采样字节中连接匹配、候选与未识别的比例。加密 DNS、仅使用 IP 的连接、旧记录及早于采集建立的连接可能仍然只有 IP。

0.1.8 在路由器上全局保存受管设备观察到的 IP 和域名关系。升级会合并旧版按设备保存的映射和现存流量记录。同一个 IP 与域名组合只保存一次，合并来源并保留最近记录日。同一 IP 对应的不同域名会分别保留。插件首页的「历史域名映射」支持按 IP 或域名查找。全局映射批量保存到 `/etc/family-access/domain-map.json`。实时域名判断使用有效 DNS 证据和当前连接。

设备访问明细会按目标 IP 查询全局历史映射及最近的连接记录。已有域名证据以「历史域名候选」显示，可直接按域名搜索。历史候选可能来自同一 IP 上的其他服务，只有当前记录的连接级证据参与确认归组和域名覆盖率。

## 应用规则订阅

在插件首页打开「应用规则订阅」，可同步 MetaCubeX 发布的完整 GeoSite 和 GeoIP 目录。启用后每 24 小时检查，支持立即同步。升级时已有任一订阅启用的设备会自动开始整库同步。通过 jsDelivr 或 GitHub Raw 下载，校验两个数据文件后再原子替换索引。失败后每 10 分钟重试，匹配继续使用上次成功的缓存。

应用规则库显示各规则分组对应的插件分类，可按分组、分类、域名或 IP 查找。设备记录中，可信域名唯一命中的应用参加汇总，手工分组优先。DNS 推断、纯 IP 网段和重叠规则均显示候选。GeoIP 含国家和网络归属等分类。查到 GeoIP 网段可以提供线索；同一地址可能被多个服务共用。索引会独立存放在路由器上，首次构建后约占 103 MiB，固件升级后会重新同步索引。[上游规则与许可](https://github.com/MetaCubeX/meta-rules-dat)

## 分类与名单

设备详情的「分类」列可显示多个分类并支持搜索。域名候选或服务 IP 网段命中的分类标为「分类候选」。Google Play 属于「应用商店」。游戏使用上游的 `category-games`。视频使用 YouTube、哔哩哔哩、抖音等视频服务的列表。教育使用 Khan Academy、Coursera、Duolingo 和 Udemy 的列表。

设备设置中的分类规则可选白名单和黑名单。黑名单先判断，有白名单时，其余分类与未匹配的流量在 OpenClash 中拒绝。纯黑名单只拒绝命中分类。按 MAC 纳管的设备可先在「网络 → DHCP/DNS → 静态租约」保留专属固定 IP，再填入分类规则。固定 IP 纳管直接使用该地址。

保存后，从设备详情点「导出分类规则」。在 OpenClash 中，将导出的列表项合并到**顶部自定义规则**的 `rules` 列表，应用前先检查配置。OpenClash 负责执行它接管的流量。插件的每周时段仍由插件执行。已导出的规则更新、停用和删除均在 OpenClash 操作。白名单涉及的登录、更新或共享 CDN 域名可能需要额外放行。[OpenClash 自定义规则实现](https://github.com/vernesong/OpenClash/blob/master/luci-app-openclash/root/usr/share/openclash/yml_rules_change.sh)

## 构建与安装

当前构建目标为使用 **opkg 的 OpenWrt x86/64**。需要 `luci-base`、`rpcd`、`ubus`、`uci`、`ip-full` 和 `nftables-json` 和 `ca-bundle`。流量采集依赖可读的 `/proc/net/nf_conntrack` 和连接字节统计。

1. 在装有 Go 1.24 或更新版本、GNU tar 和 gzip 的 Linux 开发机运行下列命令。
2. 校验 `dist/SHA256SUMS`，把两个 IPK 上传到路由器的 `/tmp`。在路由器上对照发布清单校验文件哈希。
3. 在路由器运行安装预演，确认依赖及将变更的包，然后安装。LuCI「系统 → 软件包」也可以上传，顺序是后端包、界面包。

```sh
./native/build.sh dist
(cd dist && sha256sum -c SHA256SUMS)
```

在路由器执行以下命令。

```sh
opkg --noaction install /tmp/family-accessd_0.1.16-r2_x86_64.ipk \
                       /tmp/luci-app-family-access_0.1.16-r2_all.ipk
opkg install /tmp/family-accessd_0.1.16-r2_x86_64.ipk \
             /tmp/luci-app-family-access_0.1.16-r2_all.ipk
```

## 使用与撤回

1. 登录 LuCI，在「服务 → 家庭上网管理」中点「设备详情」，然后在右侧选择「纳管设备」。也可以从设备列表手工添加 MAC 或固定 IP。已纳管设备在列表最前，包括暂时离线的设备。「仅看已纳管」可隐藏其他设备。可在「设备详情 → 编辑管理配置」填写或清空备注，备注会显示在设备列表。
2. 以「仅记录」保存。等待采集周期后刷新页面，在「近 7 天设备流量」查看总量，点「设备详情」或「访问目标」可打开设备页。左侧选择日期、搜索和翻阅明细，访问目标按该设备当天最后一次采集到各目标 IP 流量的时间降序排列。旧记录没有时间时显示「—」。右侧显示流量统计、纳管状态和每周允许时段。旧版「其余访问目标」保留为旧版合并记录。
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
| OpenWrt 24.10.5 dnsmasq 与隔离 Linux 网桥 | 0.1.6 的 IPv4/IPv6 UDP DNS、共享 IP 多候选、未纳管设备排除等 |
| Chromium | 合成数据 Demo、设备与 App 操作、模式切换及流量汇总 |

设备详情页在 OpenWrt 的 Argon 2.4.3 主题上通过桌面和移动布局验收。时段规则在 OpenClash TUN 与流量加速开启的无 VLAN virtio 网桥上有单设备实测。0.1.6 的实机域名覆盖率、长期运行、硬件卸载计量和其他架构仍待验收。[公开测试记录](docs/validation/index.html)

本地可直接打开 [demo.html](demo.html)。需要局域网预览时，将环境变量 `FAMILY_ACCESS_PREVIEW_HOST` 设为开发机的局域网 IP，再运行 `node lab/preview_server.mjs 8816`。[开发与部署文档](docs/development.html)
