# n2n6-hos

基于 `https://github.com/sinnerliu/n2n6` 移植的 HarmonyOS（鸿蒙 7 / Stage 模型）`n2n6` 虚拟局域网客户端。

## 特性

- **双栈核心**：直接内置精简后的 `n2n6`（`2.3_7.1.9`）纯 C 核心，零 OpenSSL / zstd 依赖。
- **精简裁剪**：移除了 `socks5`、`upnp` 以及其他桌面平台 `tuntap` 源码。
- **L3 ↔ L2 适配**：内置 `tuntap_ohos.c`，实现 IPv4 ARP 与 IPv6 NDP 的用户态 `tun2tap` 转换。
- **防回环保护**：外层 `udp_sock` / `udp_sock6` 通过 `vpnConnection.protect()` 保护。
- **灵活路由**：支持默认网段（`0.0.0.0/0` 及可选 `::/0`）走指定网关，并支持自定义子网路由（`CIDR` 或 `CIDR via 网关`）。
- **云端打包**：通过 GitHub Actions 在 `ubuntu-latest` 上使用 HarmonyOS Command Line Tools 自动编译 NDK 动态库与 HAP 包。

## 目录结构

- `entry/src/main/cpp/n2n6/`：精简后的 `n2n6` 核心源码（仅保留最小 `#ifdef __OHOS__` 挂钩）
- `entry/src/main/cpp/tuntap_ohos.c`：鸿蒙 TUN `fd` 与 L2 以太网帧转换层
- `entry/src/main/cpp/n2n_runner.c`：`edge` 后台线程与唤醒控制管道
- `entry/src/main/cpp/napi_init.cpp`：N-API 桥接与线程安全回调
- `entry/src/main/ets/vpnability/N2nVpnExtAbility.ets`：独立 VPN 扩展进程
- `entry/src/main/ets/pages/Index.ets`：连接配置、路由设置与运行日志界面
- `.github/workflows/build-hap.yml`：GitHub Actions 自动打包工作流

## 构建说明

推送到 `main` 分支或在 GitHub 仓库 **Actions** 页面手动触发 **构建鸿蒙 HAP**，构建完成后可在 Artifacts 中下载 `n2n6-hos-unsigned-hap`。

> **提示**：CI 默认产出**未签名 HAP**，如需真机安装，请使用鸿蒙开发者签名证书（`.p12` / `.cer` / `.p7b`）签名后安装。
