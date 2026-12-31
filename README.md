# TailRemote IPv6 分支（lgren/tailremote_ipv6）

基于原版 [TailRemote](https://github.com/LewisOrton/tailremote) **v2.5.1** 的个人分支，主要增加了 **Direct Network（LAN / VPN）的 IPv6 支持**、**自定义访问密码 / 自定义地址**，并把 Windows 更新清单改为从本仓库读取。

- 本仓库：<https://github.com/lgren/tailremote_ipv6>
- 原版项目：<https://github.com/LewisOrton/tailremote>
- 当前版本：**`2.5.1.2`**

> 原版是一款 0.5 MB 级的原生远程桌面被控端（macOS / Windows / Linux），通过 Tailscale 或 LAN 直连，用任意浏览器作为查看端，P2P WebRTC 串流 120fps 硬件 HEVC。本分支只在其基础上做增量改造，核心架构、协议与绝大部分功能仍来自原版。

![alt text](docs/assets/TailRemote.png)

---

## 相比原版改了些什么

### 1. Direct Network 支持 IPv6（Windows / Linux / macOS）

- Direct Network 的 HTTP 服务由 IPv4 单栈改为**双栈监听**（`::`，同时接受 IPv4 / IPv6；系统不支持 IPv6 时回退到 `0.0.0.0`）
- 枚举并展示全局单播 / ULA IPv6 地址，自动排除回环、链路本地 `fe80::/10`、多播、IPv4-mapped 等地址
- 分享链接、二维码、地址列表对 IPv6 自动加方括号，例如：
  `http://[240e:39c:3f:6a10::31]:7444/t/<访问码>`
- 双栈监听收到的 IPv4-mapped 对端地址归一化为普通 IPv4，不影响原有 IPv4 逻辑
- Windows 的 DNS-SD mDNS 支持发布 IPv6（AAAA 记录）
- Linux 端新增本地 IPv6 地址收集，用于分享 URL、面板地址列表、CLI 和 WebRTC host 候选
- macOS 端 DirectNetwork 枚举 / 解析 / URL 格式化支持 IPv6，mDNS 优先 IPv4、回退 IPv6

### 2. Windows 面板新增 IPv6 开关（默认关闭）

- 位置：面板 **LAN / VPN** 页，Direct Network 卡片内
- 默认关闭：Direct 只监听 IPv4（`0.0.0.0`），状态、下拉框、分享链接、二维码、mDNS、WebRTC 候选都只包含 IPv4
- 打开后：重新绑定双栈（`::`），展示并广告 IPv6 地址
- 配置持久化到 `settings.json` 的 `directNetwork.ipv6`；`/api/direct` 接受 `{"ipv6": true/false}`，状态返回 `direct.ipv6`
- 旧配置缺少该字段时默认关闭

### 3. Windows Direct Network 的 ICE / 临时 IPv6 修复

- 生成 WebRTC 应答时，除了 Host 头匹配的地址，还会广告本机所有网卡地址作为 ICE 候选（与 Linux 实现一致）
- 原因：Windows 通配 UDP 套接字出站默认会选择**临时隐私 IPv6 源地址**，如果只广告稳定地址，浏览器收到的 STUN 回包源地址与探测候选不一致会被 ICE 丢弃，表现为 host 侧 `iceState=connected` 但一直停在“正在连接主机…”
- 遵守 IPv6 开关：关闭时不追加 IPv6 候选；候选数量上限 16 个

### 4. Windows 切换 IPv6 同端口重绑定修复

- 修复打开/关闭 IPv6 开关时报 `Could not bind Direct Network port 7444` / 面板 `host request failed`
- 同端口切换地址族时先停止旧监听器再绑定新地址；绑定失败会自动恢复旧监听器
- 面板会显示服务端返回的具体错误文案，而不是笼统的 `host request failed`

### 5. 访问码与自定义密码

- 面板 Direct 卡片“复制链接”右侧新增普通按钮 **`复制 XXXXXX`**（XXXXXX 为当前访问码），点击只复制访问码
- 新增自定义密码输入框（单独一行），支持字符：字母、数字以及 `- . _ ~ ! @ $ % ^ & * + = :`，长度 1–64，回车或失焦保存，留空清除
- 两种凭证路径分离：
  - 访问码：`http://<ip>:<端口>/t/<访问码>`（`/T/` 同样支持，二维码沿用）
  - 自定义密码：`http://<ip>:<端口>/p/<密码>`
- 访问码与自定义密码**同时有效**；`/?token=` 登录兼容两种凭证
- **分享链接与二维码保持使用访问码**（设置自定义密码后不会替换成密码链接）
- 点击刷新/轮换访问码时**不会清除自定义密码**
- 密码输入框右侧新增 **“复制密码链接”** 按钮：
  - 密码为空时按钮禁用
  - 点击复制 `http://<当前选中地址>:<端口>/p/<密码>`（特殊字符做 URL 编码）
  - 与“复制链接”按钮同样的链接图标、绿勾和光晕已复制动画

### 6. 自定义 IP / 域名

- IPv6 开关右侧新增输入框，可手动输入 IPv4、IPv6（可带/不带方括号）或域名，回车或失焦保存，留空清除
- 输入内容会经过校验（拒绝协议头、路径、空格、非法域名字符等），非法时面板弹出服务端错误提示
- 保存后会在接口下拉框中作为**第一项**展示：`自定义 · <地址>`，可选中它复制链接/显示二维码
- 分享 URL 仍统一使用访问码 `/t/<访问码>`

### 7. 面板 UI 细节

- 收紧 IPv6 文字与开关之间的间距
- 自定义密码输入框改为自绘圆角字段 + 嵌入无边框 EDIT，与下拉框风格一致
- 修复首次打开面板时密码输入框不出现、需要点击“复制访问码”或刷新后才出现的问题
- 布局调整为：
  1. `IPv6` 开关 + 自定义 IP/域名输入框
  2. 接口下拉框单独一行
  3. `复制链接` / `复制 XXXXXX` / `刷新` 一行
  4. 自定义密码输入框 + `复制密码链接` 一行

### 8. Windows 更新清单改为本仓库

- 仓库根目录新增 `latest.json`，当前版本 `2.5.1.2`
- Windows 更新检查地址改为：
  `https://raw.githubusercontent.com/lgren/tailremote_ipv6/main/latest.json`
- 不再提示升级到官方 2.5.1，也不会被官方安装包覆盖掉本分支的 IPv6 改动
- Linux / macOS 的更新地址保持原版不变

### 9. 版本号

- Windows / Linux / macOS 默认版本与 `latest.json` 统一为 **`2.5.1.2`**（不再使用 `2.5.1-ipv6`）
- Windows exe 的 `FileVersion` / `ProductVersion` 会显示 `2.5.1.2`（面板、CLI `tailremote status`、安装器均能读到）
- 产物名统一为 `TailRemote-ipv6-<版本>-windows-x64-...`，如：`TailRemote-ipv6-2.5.1.2-windows-x64-setup.exe`、`TailRemote-ipv6-2.5.1.2-windows-x64.zip`

### 10. 测试与文档

- Windows 单测增加 IPv6 地址过滤/URL/配置开关、密码校验、自定义地址校验等用例
- Windows HTTP 契约测试增加：IPv6 同端口重绑定、自定义密码 `/p/` 与访问码 `/t/` 分离、轮换保留密码、自定义地址下拉首项等
- Linux / macOS 对应测试补充 IPv6 URL / 解析 / 排除规则用例
- 新增 [action使用.md](action使用.md)：推送、触发 GitHub Actions、查看结果、下载产物与网络/登录排查记录

### 11. Windows Direct Network 内置 HTTPS 与双端口

- Direct Network 拆成 HTTP / HTTPS 两个可独立开关的监听端口，默认 **17444**（HTTP）与 **17445**（HTTPS），且默认 **HTTP 与 HTTPS 同时开启**；旧配置里已保存的端口/开关保持不变
- `TailHTTP` 原生支持 TLS（Windows SChannel，TLS 1.2）；首次开启 HTTPS 时自动生成自签证书并持久化到 `ProgramData\TailRemote\direct-tls.pfx`（SAN 包含本机网卡地址与自定义地址），无需额外程序
- Direct 鉴权按连接是否 TLS 自动切换 Origin 校验（`http://` / `https://`）并为 Cookie 加 `Secure`；`Request` 增加 `tls` 标记
- 面板标题后由 `:端口` 改为单一标签 `http:<端口>, https:<端口>`，点击打开设置弹窗：可分别开关 HTTP / HTTPS、修改端口，并说明 HTTPS 自签证书的注意事项
- 配置持久化到 `settings.json` 的 `directNetwork.http` / `https` / `port` / `httpsPort`；`/api/direct` 接受对应字段，状态返回这些字段
- HTTPS 开启时分享链接 / 二维码优先使用 `https://<地址>:<端口>`，否则回退 `http://`
- 防火墙 TCP 规则同时放行已启用的 HTTP / HTTPS 端口；mDNS 在 HTTPS 开启时广告 `https` 与 HTTPS 端口

---

## 使用提示

1. 启动 `TailRemote.exe`，打开面板进入 **LAN / VPN** 页；标题后显示 `http:<端口>, https:<端口>` 标签（默认 `http:17444, https:17445`，两者默认都开启）
2. 点击任一端口标签打开端口设置：可分别开关 HTTP / HTTPS 并修改各自端口；HTTPS 使用内置 TLS（SChannel）+ 自签证书（`direct-tls.pfx` 生成在 `ProgramData\TailRemote\`），首次访问浏览器会提示证书不受信任，选择继续访问或信任该证书即可
3. 打开 **IPv6** 开关后，下拉框会列出可用的 IPv6 / IPv4 地址；可在右侧输入框填写自定义 IP/域名
4. HTTPS 开启时 `复制链接` / 二维码使用 `https://<ip>:<端口>/t/<访问码>`（优先 HTTPS），关闭时使用 `http://...`
5. 需要更易记的密码时，在自定义密码输入框填写密码并回车，随后可用：
   `http(s)://<ip>:<端口>/p/<密码>` 访问
6. `复制密码链接` 复制当前选中地址对应的 `/p/<密码>` 链接
7. 远程解锁（锁屏 / UAC）、虚拟显示器、文件传输、剪贴板等其余功能与原版一致

> 注意：Direct Network 默认仍是明文 HTTP；开启 HTTPS 后页面与信令走 TLS，WebRTC 媒体本身仍为 DTLS-SRTP 加密。需要受信任证书时仍可使用原版的 Tailscale Serve 模式，或在前面加 Caddy/nginx 做 TLS 终结。

---

## 致谢与原版

- **原版项目**：[LewisOrton/tailremote](https://github.com/LewisOrton/tailremote)
- **原版作者**：Lewis Orton（[个人主页](https://lewiso.com/about) · [X/Twitter](https://x.com/mumblinglewis)）
- **原版官网与文档**：<https://tailremote.com> · <https://tailremote.com/docs>
- 原版版权归 Lewis Orton 及原版贡献者所有；本分支仅做增量改造，感谢原版作者及所有贡献者开源的优秀作品。

本仓库是**非官方个人分支**，与原版作者、Lewis Orton 及原版 TailRemote 项目**没有隶属、合作、赞助或背书关系**；`TailRemote` 名称及相关标识仅用于说明代码来源，相关权利归其权利人所有。本分支代码按 **AGPL-3.0** 许可证分发，详见 [LICENSE](LICENSE)；第三方组件说明见 [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)。本项目与 Tailscale Inc. 无关。
