<h1 align="center">
  <img src="docs/media/clawrdp.svg" alt="" width="108" height="108"><br>
  ClawRDP for macOS
</h1>

<p align="center">
  <a href="README.md">English</a> · <strong>简体中文</strong>
</p>

![ClawRDP 产品示意图，Windows 笔记本远程连接一台没有外接显示器的 Mac mini](docs/media/hero.jpg)

<p align="center">
  <a href="https://github.com/itguyvv/clawrdp-for-macos/releases/download/v1.0.3/ClawRDP-1.0.3-arm64.zip"><strong>下载 Apple 芯片版 ↓</strong></a>
  &nbsp; · &nbsp; <a href="https://github.com/itguyvv/clawrdp-for-macos/releases/tag/v1.0.3">发布说明</a>
  &nbsp; · &nbsp; <a href="#快速开始">快速开始</a>
  &nbsp; · &nbsp; <a href="docs/README.md">技术文档</a>
</p>

**ClawRDP 让 Mac 成为 RDP 远程桌面服务器。** 即使 Mac mini 没接显示器，你也可以从 Windows 笔记本、平板、另一台 Mac 或 Linux 电脑打开它的桌面。ClawRDP 在 Mac 菜单栏中运行，另一端用现有的远程桌面客户端就能在局域网内直连。

**主机要求** · Apple 芯片（M1 或更新）及 macOS 14 或更高版本　**版本** · 1.0.3　**许可** · [Apache 2.0](LICENSE)

## 快速开始

1. **在被控 Mac 上安装。** [下载 arm64 压缩包](https://github.com/itguyvv/clawrdp-for-macos/releases/download/v1.0.3/ClawRDP-1.0.3-arm64.zip)，解压后将 `ClawRDP.app` 移入“应用程序”。登录 Mac 后打开它。
2. **按向导授予两项权限。** “屏幕录制”用于传输画面，“辅助功能”用于接收鼠标和键盘操作。如果系统提示重启应用，选择“退出并重新打开”。
3. **设置 ClawRDP 专用密码。** 可保留自动生成的密码，也可自行设置至少 12 位的独立密码。向导最后会显示地址、用户名和证书指纹。
4. **从同一网络内的另一台设备连接。** 填入向导中的地址、用户名和 ClawRDP 专用密码。客户端提示确认证书时，先与 Mac 上显示的指纹核对，一致后再接受。

![填写示例，将地址 studio.local 填入计算机名，alex 填入用户名，密码使用 ClawRDP 的专用密码](docs/media/connect.svg)

*图中均为示例。实际信息请在菜单栏的 ClawRDP → Settings → General → Connect 中查看。默认端口为 TCP 3389。*

| 客户端 | 连接方法 |
| --- | --- |
| Windows | 按 **Win + R**，输入 `mstsc`。将地址填入“计算机”，点击“显示选项”填写用户名。 |
| macOS | 在 **Windows App** 中选择 **+ → Add PC**，将地址填入 **PC name**。高分屏可尝试开启 **Optimize for Retina displays**。 |
| iPad、iPhone 或 Android | 在 **Windows App** 中用 Mac 的地址添加一台 PC，点按保存的设备即可连接。 |
| Linux | 在 Remmina 中添加 RDP 连接，或使用下方的 FreeRDP 3 命令。请替换示例地址和用户名。 |

```sh
xfreerdp3 /v:studio.local /u:alex /dynamic-resolution /gfx:avc420
```

<details>
<summary>校验 v1.0.3 下载文件</summary>

在 ZIP 所在目录运行以下命令，将输出的摘要与[发布页提供的 SHA-256](https://github.com/itguyvv/clawrdp-for-macos/releases/download/v1.0.3/ClawRDP-1.0.3-arm64.zip.sha256) 对比。

```sh
shasum -a 256 ClawRDP-1.0.3-arm64.zip
```

</details>

## 日常使用

**让桌面适配远端屏幕。** 自动模式下，没接显示器的 Mac 会按客户端分辨率创建虚拟显示器。接有显示器时，默认共享主屏幕。也可以在 **Settings → Display & Quality** 手动选择显示模式。

**传声音、复制文件、沿用快捷键。** 你可以在客户端播放 Mac 的声音、让 Mac 本机静音，或交换 Ctrl 与 Command 键。支持剪贴板重定向的客户端可以双向复制文字、图片和文件。相关选项位于 **Settings → General**。

**出门后连接家里的 Mac。** 默认仅允许本地网络访问。可按 [Tailscale 指南](docs/remote-access.md) 组建私有网络，避免将 3389 端口暴露到公网。

### 在平板和手机上操作

<img align="right" src="docs/media/touch.jpg" width="43%" alt="平板触控示意图，手指滑动远端 Mac 桌面">

在支持 RDP 触控事件的客户端上，快速滑动即可滚动页面。要拖动窗口或选中文字，先按住片刻再移动手指。

- **单击**　轻点屏幕。
- **右键**　长按或双指轻点。
- **滚动**　单指或双指滑动。
- **缩放**　双指捏合或张开。

<br clear="both">

## 画面如何传输

![两条编码路径，硬件 H.264 和 ClearCodec 与 RemoteFX Progressive 混合分块编码](docs/media/streaming.svg)

ClawRDP 根据客户端在连接时声明的解码能力选择传输方式。

- **硬件 H.264（AVC420）**。H.264 会话以固定帧率采集，最高 60 fps，编码器会根据网络情况调整码率。
- **混合分块编码**。对没有声明 AVC420 支持的客户端，包括部分移动端，ClawRDP 只发送发生变化的 64 × 64 图块。文字和纯色界面图块由 ClearCodec 无损编码，复杂图块由 RemoteFX Progressive 根据网络拥塞情况调整质量。[Rust 核心](core/clawrdp-core) 包含与 FreeRDP 参考数据比对的 RLGR1 测试。

<details>
<summary>实验性 UDP 传输</summary>

图形数据默认通过 TCP 传输。要试用可靠的 RDPUDP2 隧道，请在 Mac 上运行以下命令，然后退出并重新打开 ClawRDP。

```sh
launchctl setenv CLAWRDP_RDP_UDP 1
```

UDP 需手动开启。已用 Windows 自带远程桌面客户端（mstsc）在局域网验证 4K 图形经 UDP 传输，并在同一会话内自动回退到 TCP。跨网和长时间运行仍待验证。要恢复默认的 TCP，运行 `launchctl unsetenv CLAWRDP_RDP_UDP` 后重启应用。

</details>

<details>
<summary>通过 MCP 和 Agent API 在本机自动操作</summary>

Agent API 默认关闭。在 **Settings → Agents** 中开启后，可为受信任的本地工具创建令牌。随应用提供的 `clawrdp-mcp` 可以截屏、发送输入和管理虚拟显示器。点击屏幕上的 **Stop** 可关闭代理访问。启用前请阅读[配置与权限指南](docs/agent-api.md)。

</details>

## 使用限制

- ClawRDP 共享已登录用户的桌面。Mac 锁屏时，客户端可能只看到壁纸。首次配置和重启后的首次登录请预留本地操作条件。
- 同一时间仅支持一个 RDP 客户端。新客户端成功登录后会接替当前连接。
- 音频、剪贴板、文件传输和触控功能取决于客户端支持情况及重定向设置。

## 常见问题

| 现象 | 排查方法 |
| --- | --- |
| 无法连接 | 在菜单栏确认状态为 **Ready**。如果 `.local` 名称无法解析，改用 Mac 的局域网 IP，并在 **Settings → Security** 核对端口。 |
| 登录失败 | 请使用 ClawRDP 显示的用户名及专用密码。同一 IP 在 5 分钟内连续失败 20 次后，请等待 5 分钟再试。 |
| 黑屏或无法操作 | 先解锁 Mac。在“系统设置 → 隐私与安全性”中核对屏幕录制和辅助功能权限，重新打开应用。 |
| 没有声音或无法复制 | 检查 **General** 和客户端的重定向设置，修改后重新连接。 |
| 画面卡顿 | 在 **Display & Quality** 中尝试 **Low bandwidth**。菜单中的 **Show Stats Overlay** 可显示会话统计信息。 |

还没解决？查看菜单栏里的 **Connection Log**，或[提交问题](https://github.com/itguyvv/clawrdp-for-macos/issues/new?template=bug_report.yml)。分享诊断文件前请先检查个人信息。

## 从源码构建

需要 Apple 芯片 Mac、macOS 14 或更高版本、Xcode 16 或更高版本、XcodeGen 和近期稳定版 Rust（1.88+）。在仓库根目录运行以下命令。

```sh
brew install xcodegen
make build
open app/build/Build/Products/Release/ClawRDP.app
```

运行 `make test` 执行 Rust 和 Swift 测试，或用 `make test-core` 单独测试 Rust 核心。另见[贡献指南](CONTRIBUTING.md)、[系统架构](docs/architecture.md)、[设计决策](docs/decisions.md)和[更新日志](CHANGELOG.md)。

## 致谢与许可

本项目基于 [HMAKT99](https://github.com/HMAKT99) 及贡献者开发的 [ClawTank](https://github.com/HMAKT99/ClawTank) 定制，针对无显示器的 Mac mini 使用场景进行了改进。协议实现基于 [IronRDP](https://github.com/Devolutions/IronRDP)，编解码测试使用 [FreeRDP](https://github.com/FreeRDP/FreeRDP) 参考数据。

采用 [Apache License 2.0](LICENSE)，详见[第三方声明](THIRD_PARTY_NOTICES.md)。
