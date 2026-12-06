# Clash for Mac (`cfw-rs`)

Apple Silicon / macOS 网络客户端。本工作区保留 0.4 分支源码与后续未提交工作；本机当前安装版本、0.5 开发工作区和此分支分别核对。先读 [文档入口](docs/README.md)，按任务选择构建说明或历史故障，不再从几十份退休记录中推断现状。

## 故障后恢复系统直连

需要恢复系统直连时，可通过菜单或 Command-Q 正常退出 CFM。退出时应用会停止服务并恢复代理设置。详见[故障处理说明](docs/README.md)。

## 模块与契约

- `cfw-engine-api`：版本化的引擎类型和 native 边界消息。
- `cfw-application`：协调模式切换、所有权、失败及恢复。
- `cfw-singbox-config`：受支持配置的类型校验与 native 投影。
- `cfw-apple-network` 与 `native/macos`：Host Bridge、ProxyAgent、Packet Tunnel 及 Apple 平台边界。
- UI 和安装行为以当前分支的构建输入为准；0.5 原生 UI 的实现/验收不要套用旧 Tauri 描述。

System Proxy、Tunnel 及组合模式需要区分。发现进程、服务注册、签名/公证通过、实际数据转发和退出恢复是不同结果；不能互相代替。凭据继续由既有受限存储/传输边界处理，配置中不写明文秘密。旧 root helper、下载替代核心或未经验证的 fallback 不是修复入口。

Android/iOS 不是本项目的应用目标；[iOS 物理测试 peer](tools/physical-transport-peer-ios/README.md) 仅是单独绑定身份和证据的测试设施。

## 开发与发布

- [工程规则](docs/engineering-standards.md) 定义错误、资源、验证边界。
- 实际工具链与依赖版本来自 [dependency_pins.env](scripts/dependency_pins.env)、各锁文件及对应构建 receipt，不在本页再维护会漂移的版本副本。
- [供应链说明](docs/supply-chain.md) 定义 source-built libbox、固定补丁与产物来源检查；不手工替换 vendor 二进制。
- [RELEASE.md](RELEASE.md) 定义本分支的构建与发布程序；[构建分配台账](docs/release/build-allocations-v040.json) 确定身份状态。
- [历史故障](docs/release/lessons-and-history.md) 保留已经发生的失败和经验；历史通过不自动继承给新代码或新安装。

## License

Copyright (C) 2026 bill.

This project is licensed under the GNU General Public License, version 3 or (at
your option) any later version. See [`LICENSE`](./LICENSE). Distributions must
provide the complete corresponding source and the required license and
modification notices. Reference-only third-party artifacts retain their own
terms and are identified beside the material; see
[`reverse/cfw-0.20.39-arm64/THIRD_PARTY_NOTICES.md`][reference-notice].

[reference-notice]: ./reverse/cfw-0.20.39-arm64/THIRD_PARTY_NOTICES.md
