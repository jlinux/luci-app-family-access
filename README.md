# 家庭上网管理 · LuCI Family Access

OpenWrt 的原生 LuCI 插件。安装后从路由器的 **服务 → 家庭上网管理** 进入，沿用现有 LuCI 登录。

## 0.1.0 功能

- 结合 LAN 邻居表和 DHCP 租约发现设备。通过 MAC 或固定 IP 纳管。
- 默认仅记录。按设备、日期和目标 IP 查看最近 7 天可见连接的上传、下载流量。
- 符合执行条件时，可设置每周联网时段、跨夜时段与暂停。仅记录模式可以保存待用时段。
- 停止服务会撤回插件自己的 nftables 表。停止续期后，已下发的阻断元素会在 15 秒内过期。卸载保留本地设置和流量历史。

流量统计来自定期采样的 conntrack 字节数。短连接和部分卸载流量可能漏计。检测到活动的 flowtable、启用的 OpenClash 或运行中的 TUN 时，首版提供仅记录模式。域名归属、HTTPS 完整 URL 和按 App 拦截尚未实现。浏览器 Demo 使用模拟数据展示计划中的应用分组。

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
opkg --noaction install /tmp/family-accessd_0.1.0-r1_x86_64.ipk \
                       /tmp/luci-app-family-access_0.1.0-r1_all.ipk
opkg install /tmp/family-accessd_0.1.0-r1_x86_64.ipk \
             /tmp/luci-app-family-access_0.1.0-r1_all.ipk
```

## 使用与撤回

1. 重新登录 LuCI，在「服务 → 家庭上网管理」里选中设备并点「纳管」。如果邻居表还未发现设备，可以手工添加 MAC 或固定 IP。
2. 以「仅记录」保存。等待采集周期后刷新页面，在「近 7 天设备流量」查看总量，在「访问目标」查看每天各目标 IP 的上下行。
3. 「执行规则」可用时，先选一台测试设备，配置允许的星期与时段。切回「仅记录」可停止执行并继续采集。
4. 从 SSH 停止服务可撤回插件规则。需要卸载时，先移除 LuCI 界面，再移除后端。

```sh
/etc/init.d/family-accessd stop
opkg remove luci-app-family-access
opkg remove family-accessd
```

设置位于 `/etc/family-access/settings.json`，持久化流量历史位于 `/overlay/family-access/usage.json`。

## 实际测试环境

| 环境 | 已验证 |
| --- | --- |
| 官方 OpenWrt **24.10.5 x86/64 rootfs**，Docker 内运行，使用 Linux 宿主内核 | `opkg` 安装与卸载、`procd` 启动、LuCI 菜单与 ACL 文件安装、`rpcd` 查询和保存仅记录设置 |
| Linux 网络命名空间与 nftables | 生成规则实装、IPv4/IPv6、既有 TCP 连接、普通设备连通、本地服务、撤回和过期 |
| Chromium | 合成数据 Demo、设备与 App 操作、模式切换及流量汇总 |

完整 LuCI 页面登录、目标路由器长期运行、硬件卸载计量、OpenClash TUN 下执行规则，以及其他版本或架构仍待验收。[公开测试记录](docs/validation/index.html)

本地可直接打开 [demo.html](demo.html)。需要局域网预览时，将环境变量 `FAMILY_ACCESS_PREVIEW_HOST` 设为开发机的局域网 IP，再运行 `node lab/preview_server.mjs 8816`。[开发与部署文档](docs/development.html)
