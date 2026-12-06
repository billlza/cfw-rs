# CFM 历史故障与构建沿革

这是工作区内唯一的退休构建阅读入口。记录帮助定位故障和理解约束，不代表当前候选状态。当前分配以 [构建台账](build-allocations-v040.json) 及实际任务工作区为准；当前操作先看 [文档入口](../README.md)。

## 故障后恢复系统直连

需要恢复系统直连时，可通过菜单或 Command-Q 正常退出 CFM。

正常退出会停止服务、恢复代理设置并释放资源。若退出失败或仍有代理或隧道残留，请保留配置、凭据和恢复日志，以便排查。

退休记录反映各次采集时的网络条件。复现实验时请记录当前环境，并保留原候选的收据和签名身份。

## 先按问题找记录

| 问题 | 历史记录 |
|---|---|
| 签名、私有目录、工具链和失败状态 | 40021–40043 |
| 进程交接、依赖未接入、用户授权 | 40044–40056 |
| Provider 身份、utun、DNS、测试干扰 | 40057–40060 |
| Native envelope、跨代状态、Off 与 Stop | 40062–40066 |
| 票据、DNS 优先级、启动、SOCKS 超时 | 40067–40072 |

这些是原文记录的历史观察，本次文档整理没有重新运行这些实验。原始签名、安装、实验目录保持不变。以下条目吸收了 47 份退休说明和 1 份票据诊断；原文精确字节与删除前 SHA-256 单独收在一份压缩恢复包中，不再形成多个工作说明入口。

<a id="ga-build-40031"></a>
## GA build 40031 retirement

隔离 Python 调用丢失 sibling import，嵌套签名成功不代表 Host/canonical 签名完成。

原始条目：`ga-build-40031-retirement.md`；内容 SHA-256：`53f0164fe1926d965f8573905125049dd013269aff91cc7488da500e94e8098a`。

<a id="ga-build-40032"></a>
## GA build 40032 retirement

外层与内层验证器对私有签名目录契约不一致。

原始条目：`ga-build-40032-retirement.md`；内容 SHA-256：`d06dcee5b58bb55359a6250c1437a285d56ad7c0eb996c4877f77958664cf6aa`。

<a id="ga-build-40033"></a>
## GA build 40033 retirement

事务 umask 077 使 codesign 资源文件变为 0600，被分发权限验证拒绝。

原始条目：`ga-build-40033-retirement.md`；内容 SHA-256：`d7bdc70e384d27f32d68a40f247cd4b703045cf0b5b626c91daa19530daf401a`。

<a id="ga-build-40034"></a>
## GA build 40034 retirement

签名已完成但 producer/consumer 对 mandatory promotion-lineage 字段契约不一致。

原始条目：`ga-build-40034-retirement.md`；内容 SHA-256：`3bd942aaeb8ca60514cdb108dc567bac8e111be2a95ade21673ce884c14982a2`。

<a id="ga-build-40035"></a>
## GA build 40035 retirement

终态码覆盖多个子阶段，保留无法进一步归因的限制，不能编造具体根因。

原始条目：`ga-build-40035-retirement.md`；内容 SHA-256：`4db9dc23ab9a0b0bc99432f3cd66fae32623f508414721f09d97b70ca37e2bb3`。

<a id="ga-build-40036"></a>
## GA build 40036 retirement

本地 published 容器不等于公开发布；codesign 成功 stderr 处理和 helper allowlist 问题需要保留。

原始条目：`ga-build-40036-retirement.md`；内容 SHA-256：`a1cb625d4092ce0d5f5fa0531ecd3700aac2dc403a4d45fdc7c90768ca6b5772`。

<a id="ga-build-40037"></a>
## GA build 40037 retirement

重放后来成功不能改写旧 failed journal，也不能证实历史失败的具体内因。

原始条目：`ga-build-40037-retirement.md`；内容 SHA-256：`7763d22e43b3ce9289382ae800fe2f65cf122310ab98a12b110c9a64f0e8b991`。

<a id="ga-build-40038"></a>
## GA build 40038 retirement

缺失 durable transformation receipt；外层报错不足以把失败归为单一 operational 原因。

原始条目：`ga-build-40038-retirement.md`；内容 SHA-256：`497c100f39d7fd9b1fe9ba8455f3bbbc5bab6e4a37ba0a88b76b84adbfe451b8`。

<a id="ga-build-40039"></a>
## GA build 40039 retirement

notarization outcome_unknown 不能推断为拒绝/不存在；文档明确旧继任描述保持历史含义，当前状态看 allocation ledger。

原始条目：`ga-build-40039-retirement.md`；内容 SHA-256：`92efc163b5b78e5b371e9b54be667d79ee164b76de82c9479a2f7e37e2e4979a`。

<a id="ga-build-40040"></a>
## GA build 40040 retirement

CI 通过后才出现新的依赖扫描发现；不能抹掉旧通过，也不能把新扫描说成通过。

原始条目：`ga-build-40040-retirement.md`；内容 SHA-256：`ca1c100b8d70a428a48ea8738e728e15838daba97a29f577133e02ba41aac171`。

<a id="ga-build-40041"></a>
## GA build 40041 retirement

legacy cutover 错把仍运行的 CFW 网络归给旧安装，与共存验收要求冲突。

原始条目：`ga-build-40041-retirement.md`；内容 SHA-256：`e60b64716059df92078e42740fc66a90a5837e1d923ddadaba887b8ecea067db`。

<a id="ga-build-40042"></a>
## GA build 40042 retirement

测试读取 ambient CFW_TOOLCHAIN_ROOT，使 frozen checkout 与 operator/hosted CI 行为不同。

原始条目：`ga-build-40042-retirement.md`；内容 SHA-256：`bb73569bf5623a133fd402e95a126e1a354615934aa23a2527d836a0f71e05cc`。

<a id="ga-build-40043"></a>
## GA build 40043 retirement

Swift UUID 大写与 Rust canonical lowercase 不一致；凭据仓库先写后回执，缺 profile 不等于未写 Keychain。

原始条目：`ga-build-40043-retirement.md`；内容 SHA-256：`a1ef92cb3df70bff507e022b59cdd0ee03c60defb9cb69518a2e735d6e4e681b`。

<a id="ga-build-40044"></a>
## GA build 40044 retirement

已正常退出但尚未 reap 的进程仍可 signal；kill(pid,0) 不能覆盖 proc_pidinfo 原始错误。

原始条目：`ga-build-40044-retirement.md`；内容 SHA-256：`5f26934bc1a1b31a54c9e55dd0f6c4e0da5f738e99141d711dd3960536be1580`。

<a id="ga-build-40045"></a>
## GA build 40045 retirement

正常网络启动不应强制 legacy cutover；拒绝抢占时须保留外部 owner 设置。

原始条目：`ga-build-40045-retirement.md`；内容 SHA-256：`7c3e34fd0ab6e1c8aaed26a5062f9ed1535f522e6f1f681155a2dc6b859a0c15`。

<a id="ga-build-40046"></a>
## GA build 40046 retirement

链接 ObjC archive 却没导入 Swift module，条件编译实际选择 libboxUnavailable。

原始条目：`ga-build-40046-retirement.md`；内容 SHA-256：`38360f615399928f48af7b59ed4d958a433b9da75703c84ce2badc02e9427aab`。

<a id="ga-build-40047"></a>
## GA build 40047 retirement

真实节点请求成功不是 OS 代理/TUN 通过；服务注册与 Off 证明互相依赖导致循环。

原始条目：`ga-build-40047-retirement.md`；内容 SHA-256：`45183ded6a0ac2e6b02dab4f4702a247c534f42ec65acd23ece99a00d87d0768`。

<a id="ga-build-40048"></a>
## GA build 40048 retirement

人机授权超出 RPC 期限导致失败清理；授权、运行与恢复阶段必须区分。

原始条目：`ga-build-40048-retirement.md`；内容 SHA-256：`7abbcf31a14f370099896fb370e1b950111de0c057150da54be0497faace601f`。

<a id="ga-build-40049"></a>
## GA build 40049 retirement

上传命令失败而 Apple 仍 In Progress；恢复 journal 不能假造 Off attestation。

原始条目：`ga-build-40049-retirement.md`；内容 SHA-256：`3465319f665892688498e60dc72365d5ae65bc83d05c5ccd9cbeb58b22d69b2f`。

<a id="ga-build-40050"></a>
## Build 40050 startup recovery correction

合法 quarantined/reconcile_off 在启动恢复被误判 invalid，丢失 trusted cursor 后又被 snapshot schema 拒绝。

原始条目：`ga-build-40050-retirement.md`；内容 SHA-256：`a4df0aa220696bec1fa23898bef57bb995836b36e0c3891c71d2fc5b40113ff1`。

<a id="ga-build-40051"></a>
## Build 40051 disconnected proxy controls correction

离线节点测量、saved/live group、serialized bridge opcode 缺项及取消归属的实际问题。

原始条目：`ga-build-40051-retirement.md`；内容 SHA-256：`337ec1059685a2bdf3891f7fc3e8488996b8b9056473245c7aef27fa8a2ee0c4`。

<a id="ga-build-40052"></a>
## Build 40052 network startup correction

NEMachServiceName 与 App Group 约束不匹配，包和验证器共享同一个错误期望；事件竞争又丢弃操作错误。

原始条目：`ga-build-40052-retirement.md`；内容 SHA-256：`08e1011dcd6c5da4adf1f23c1efe67676487b157974f4bae94c78e8090f44c5a`。

<a id="ga-build-40053"></a>
## Build 40053 System Proxy convergence correction

SCPreferences 写入返回早于 SCDynamicStore 收敛，立即比较制造伪失败。

原始条目：`ga-build-40053-retirement.md`；内容 SHA-256：`b4e89e2571ca06ddd755553ede7c1d117e9f5e89d3e5d5d981c1f3eb6f43ae9a`。

<a id="ga-build-40054"></a>
## Build 40054 Tunnel credential transport correction

NativeBridge 仍发 binary plist，而 Authority 只收 CFWASV01；空凭据假启动掩盖协议不一致。

原始条目：`ga-build-40054-retirement.md`；内容 SHA-256：`7da1bf03af85ad72e62b80564616c5122d4664ced0748629b0c5928e6a2a8056`。

<a id="ga-build-40055"></a>
## Build 40055 Tunnel authorization and provider-session correction

首次 VPN 用户授权耗尽 callback/ticket 期限；票据应在人机交互后发行。

原始条目：`ga-build-40055-retirement.md`；内容 SHA-256：`c9435bff476b460571f4c71a2396d527d91715ddde6fc7e5ea0f30c5b66916e5`。

<a id="ga-build-40056"></a>
## Build 40056 ticket lifetime and platform option correction

分别采样时钟使十秒票据越界；OS 额外选项字段说明不能要求整个字典仅有一个键。

原始条目：`ga-build-40056-retirement.md`；内容 SHA-256：`97b4bd0cb605da4eae09dcb62beedd0d55f69e3b396690b6653f2c3daabec112`。

<a id="ga-build-40057"></a>
## Build 40057 Provider audit-session correction

root extension 的 audit session 可以非零；旧策略误拒绝。unknown notary 同档重试与产品变更分开。

原始条目：`ga-build-40057-retirement.md`；内容 SHA-256：`a9cc44e517e4ab8edc5a9658e8e7ee3c8dcfa3f01c4bcb7c0b57dc72aa47533b`。

<a id="ga-build-40058"></a>
## Build 40058 real TUN interface binding correction

占位 interface label 不是实际 utun 名；路由实验、真实绑定修复、cleanup quarantine 证据不能混同。

原始条目：`ga-build-40058-retirement.md`；内容 SHA-256：`5191d456c833bd9b4d7482e216f4c9dd3daa40468821d0546ee2dd1a0962a7ef`。

<a id="ga-build-40059"></a>
## Build 40059: DNS recovery and manual testing handoff

过严 TLS 诊断不能解释产品超时；旧 AX finally 延迟关闭用户 TUN 是操作者干扰；保留禁止延迟网络操作的来由。

原始条目：`ga-build-40059-retirement.md`；内容 SHA-256：`cf31be1ea22354a30be2d9e8bb7e2b9be5e6f3277cb7e7d6eacf6839e02c7354`。

<a id="ga-build-40060"></a>
## Build 40060: superseded by the UDP/DNS reliability update

SOCKS 取消、UDP relay wildcard/detour 和 cleanup concurrency 的变更来源；测试通过不是长期 TUN 验收。

原始条目：`ga-build-40060-retirement.md`；内容 SHA-256：`bd455164abe8372216a3d840a47e038d89c55967506944aa2d77ce477d13b331`。

<a id="ga-build-40061"></a>
## Build 40061: superseded by everyday proxy and policy support

功能继任的产品输入与凭据/设置/安装事务连续性记录，并非无内容重复文件。

原始条目：`ga-build-40061-retirement.md`；内容 SHA-256：`4b394c57640f4e9f94a9293c71ace52138408a2f6d52173b7dccadacc79bdb50`。

<a id="ga-build-40062"></a>
## Build 40062: superseded after installed native command failures

typed dispatcher 与完整 native envelope 对 Off latency/local proxy 不一致，另有 IME 焦点和失败清理 transaction 丢失。

原始条目：`ga-build-40062-retirement.md`；内容 SHA-256：`50bf9901042bc70f4c37ce5d1a5539352407cf4f9efb0928e97777e30fafb705`。

<a id="ga-build-40063"></a>
## Build 40063: superseded after cross-generation liveness failure

旧 generation heartbeat/stop deadline 跨代作用导致 liveness 失败；须在实际 Authority state 锁内校验。

原始条目：`ga-build-40063-retirement.md`；内容 SHA-256：`28720482b411e2ae47b38d849034f9bd82eed5a9ce5496671fad8590425f5501`。

<a id="ga-build-40064"></a>
## Build 40064: owner-initiated stop and IPv6 DNS compatibility

IPv6 DNS 与 IPv6 capture 不同；owner 自发 stop 的 transition/attestation 链与授权未回答边界。

原始条目：`ga-build-40064-retirement.md`；内容 SHA-256：`6c94654a8f3b10167db80f49222f837032b6c6e56a239bba954f4f7814509dec`。

<a id="ga-build-40065"></a>
## Build 40065: consume the completed native stop

native 已 Off 但 coordinator 仍持旧 lease，反复 Stop 被拒绝；总接受重复停止的假 backend 掩盖错误。

原始条目：`ga-build-40065-retirement.md`；内容 SHA-256：`52c46ed841be8a42f591c1c3a0a5dd14a7009f096ec82ce5dc10d5462e9a33c4`。

<a id="ga-build-40066"></a>
## Build 40066: native acknowledgement of completed stops

native Stop 在 final status 被/未被读取时都需正确确认释放；签名成功的 40066 未安装，不能假造前驱。

原始条目：`ga-build-40066-retirement.md`；内容 SHA-256：`7c937793a99313c1a6a98ba6c370814acbfee7ae63e6c7121e23b6dd028b93fe`。

<a id="ga-build-40067"></a>
## Build 40067 dependency successor

瞬断原因未明确归因；依赖更新需要新产品身份，不能从分配构建号推出验收完成。

原始条目：`ga-build-40067-retirement.md`；内容 SHA-256：`13b484b9ddfbf36091dbf7275df7d92a8d8fe4c95394c5e4267ae94f41f74c7c`。

<a id="ga-build-40068"></a>
## Build 40068 Tunnel startup successor

真实 Provider 收到启动请求时票据已过期；不能延长票据/绕过重放限制冒充修复。

原始条目：`ga-build-40068-retirement.md`；内容 SHA-256：`cb31fb11611f54e672dcf6fff138749f958ad42beff9822289033520ea509a6f`。

<a id="ga-build-40069"></a>
## Build 40069 IPv6 DNS successor

导入 dns.ipv6:false 覆盖显式手动启用的优先级错误；保留旧工作连通性与继任验收区分。

原始条目：`ga-build-40069-retirement.md`；内容 SHA-256：`0f74fad14ed3d3d5d792ddf0238960ac1606139959aafafa5c8fc13ff101d982`。

<a id="ga-build-40070"></a>
## Build 40070 bounded-startup successor

黑屏启动有多个可达无限等待路径，记录没有声称某个等待就是唯一设备根因。

原始条目：`ga-build-40070-retirement.md`；内容 SHA-256：`3f9fcd0721c1cebaaa2efab54a4dcafbf7b206ca6a38a176bd78ad202fcc5b8e`。

<a id="ga-build-40071"></a>
## Build 40071 retirement

18/508 HTTPS 探针失败；5 秒 socket connect 预算被误用于需要 6.5/13 秒的 SOCKS negotiation。

原始条目：`ga-build-40071-retirement.md`；内容 SHA-256：`4c4a2d779f6cc00b322ac4cfab0d70fa033adf45cd98ad4bbfabdbc57e910bbf`。

<a id="ga-build-40072"></a>
## Build 40072 retirement

i18n 与 schema1→2 迁移导致产品变更；保留兼容设置备份和回滚条件。

原始条目：`ga-build-40072-retirement.md`；内容 SHA-256：`a3a2fe4b80e011b7f502392b37e23ac891f69a767191b8a210cef50870d5148b`。

<a id="validation-build-40021"></a>
## Validation build 40021 retirement record

notarized 但 installer 固定旧 build，缺少服务 decommission/recommission，未安装。

原始条目：`validation-build-40021-retirement.md`；内容 SHA-256：`03e4db51ee4883ef500e88522821e499970fe3f8eaaf58a03a942c5260617e6b`。

<a id="validation-build-40022"></a>
## Validation build 40022 retirement record

实际旧服务 schema 与维护调用不兼容，失败发生在任何 durable mutation 前。

原始条目：`validation-build-40022-retirement.md`；内容 SHA-256：`aa821872be9a8279fa32e9a79dbb449de069e162fbeb79ab013f627fbdce05f2`。

<a id="validation-build-40024"></a>
## Validation build 40024 retirement

主线程阻塞与权限/角色 wire 误配，不能把超时/缺字段当 Off。

原始条目：`validation-build-40024-retirement.md`；内容 SHA-256：`d7e6d5a588ac517f4261df8d70c8db757b0138f61de627ecc221461a7542cb15`。

<a id="validation-build-40026"></a>
## Validation build 40026 retirement

签名阶段 Swift 6.3.3 与 ambient swiftly 6.0.3 不同，toolchain hash 真实不一致。

原始条目：`validation-build-40026-retirement.md`；内容 SHA-256：`907129ecdf7138f08d7aff29c501c4c17eff7529c37bbb72dfcff9d41369e371`。

<a id="validation-build-40028"></a>
## Validation build 40028 retirement

两份同源 P0 成败文件缺少唯一 authoritative success 投影；不得覆盖先前失败。

原始条目：`validation-build-40028-retirement.md`；内容 SHA-256：`0cc8dd3fe0836f4ee97732dd201ed005e04323fe7edacf7d276089e3578775c7`。

<a id="tunnel-start-ticket-expiry"></a>
## Tunnel start ticket expiry

OS 启动延迟耗尽 10 秒票据，错误映射掩盖 ticket_expired；保留单次重试和 exact cleanup 等约束的来由。

原始条目：`tunnel-start-ticket-expiry.md`；内容 SHA-256：`77460b5e8be5b74c975ee299aaa65e7c8fb8157bfab7b7eea51d9a2182acae63`。

## 原始证据与恢复

构建分配、源码/应用身份、签名/公证结果继续以原始 JSON 台账和冻结候选资料为证。合并文档不替代这些机器可读记录。

按文件名可查阅[整理前的退休记录](https://github.com/billlza/cfw-rs/tree/ac981c3b6c3284824e1018de367335aa6d69433e/docs/release)，核对各构建的原始说明。
