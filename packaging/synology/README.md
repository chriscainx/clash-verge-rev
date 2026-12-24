# Clash Verge Rev for Synology DSM 7.2+

## 架构要点
- **DSM 原生桌面浮窗 (`SYNO.SDS.AppWindow`)**：安装后在 DSM 主菜单直接打开可拖拽、缩放、最小化的原生窗口（默认仅对 DSM `administrators` 管理员组显示），无需额外开启 Web 管理 TCP 端口，也无需依赖 Web Station。
- **免独立登录（复用 DSM 会话鉴权）**：前端通过同源 `/webman/3rdparty/clash-verge/api.cgi` 访问本地 Unix Domain Socket (`/var/packages/clash-verge/var/verge.sock`)，由后端校验 DSM 官方 `/usr/syno/synoman/webman/modules/authenticate.cgi`、`SynoToken` 与 `administrators` 组（GID `101`），附带 60 秒内存会话缓存与反向代理 `X-Forwarded-For` 兼容。
- **固定 `:7897` 局域网与本机混合代理口**：默认监听 `0.0.0.0:7897`（`allow-lan: true`），同时提供 HTTP 与 SOCKS5 混合代理；完全以 DSM 7.2+ 非特权 `package` 账户运行，不启用 TUN 网卡或 root 服务。
- **桌面端完整内部控制对齐**：100% 复用上游 `crates/clash-verge-*` 核心库（远程订阅拉取与定时更新、本地配置、全局/局部 `Merge.yaml`、`boa_engine` 纯 Rust `Script.js` 预处理、链式代理 `dialer-proxy`、DNS 覆写、节点测速与选择持久化、流媒体解锁检测、本地 `.zip` 与 WebDAV 备份恢复），并预置 `Country.mmdb` / `ASN.mmdb` / `geosite.dat` / `geoip.dat` 离线规则库。
- **DS920+ (`x86_64`) 与 ARM64 (`aarch64`) 硬件兼容**：`x86_64` 包内置 `mihomo-linux-amd64-v1`（兼容 Intel Celeron J4125 等无 AVX2 处理器，避免 `SIGILL`），Rust 守护进程与 CGI 网关均为纯静态 `musl` 二进制。

## 安装步骤
1. 下载对应架构的 `.spk` 安装包：
   - Intel / AMD 群晖（如 DS920+、DS923+、DS423+、SA6400 等）：`clash-verge-dsm7-x86_64-<version>.spk`
   - ARM64 群晖（如 DS223、DS420j、DS124 等）：`clash-verge-dsm7-aarch64-<version>.spk`
2. 打开 DSM **套件中心** -> 右上角 **手动安装** -> 选择 `.spk` 文件完成安装。
3. 从 DSM 左上角 **主菜单** 点击 **Clash Verge** 打开窗口，导入订阅即可通过 `NAS_IP:7897` 使用 HTTP / SOCKS5 代理。
