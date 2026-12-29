# 推送并触发 GitHub Actions 构建

本文记录本项目（`lgren/tailremote_ipv6`）从本地提交到推送 GitHub、自动触发 Actions 构建、查看结果与下载产物的完整链路。

## 前置条件

- 本地仓库：`d:\Program Files\tailremote_ipv6`
- 远端：`origin` → `https://github.com/lgren/tailremote_ipv6.git`
- 分支：`main`
- 已安装 Git（Windows 版自带 Git Credential Manager，`credential.helper = manager`）
- 能访问 `github.com:443`（如果直连超时/被重置，需要走代理，见文末“网络问题”）

## 链路总览

```text
本地修改
  → git add / git commit
  → git push origin main
      → GitHub 收到 main 新提交
      → Actions 按 workflow 的 on.push 规则自动触发
          → Build Windows (Unsigned)：Windows 编译 + 单元测试 + HTTP 契约测试 + 打包
          → CI Checks：按改动路径触发 Web / TailRTC / Linux / macOS 测试
      → 在 Actions 页面查看运行状态
      → 下载 Artifacts（或由 Release 工作流发布 Release）
```

## 具体操作

### 1. 本地提交

在项目根目录执行：

```powershell
cd "d:\Program Files\tailremote_ipv6"

git status --short          # 确认改动文件
git add -A
git commit -m "说明本次修改"
```

### 2. 推送到 GitHub

```powershell
git push origin main
```

推送成功后，`main` 的新提交会自动触发 GitHub Actions，不需要手动点“运行”。

### 3. 首次推送/新设备的登录

如果本机凭据管理器里没有 GitHub 凭据，`git push` 会自动调用 Git Credential Manager（GCM）：

1. 自动打开浏览器到 GitHub 登录/授权页面；
2. 如果是 GitHub 不认识的设备，GitHub 会发一封邮件，里面有 6 位验证码（在浏览器页面里输入）；
3. 完成授权后，GCM 把 token 保存到 Windows 凭据管理器，以后推送不再弹出登录。

注意：验证码只用于本次登录，不要发给别人；登录后凭据与推送网络是两回事，登录成功但网络不通时仍会推送失败。

### 4. 自动触发的 workflows

`.github/workflows/` 下：

| Workflow | 触发条件 | 用途 |
| --- | --- | --- |
| `build-windows.yml`（Build Windows (Unsigned)） | push 到 `main` 且改动路径命中 `windows/**`、`tailrtc/**`、`shared/**`、`web/**` 等 | 编译 Windows x64、跑单测与 HTTP 契约测试、打包安装包和 zip、上传 Artifacts |
| `ci-checks.yml`（CI Checks） | push 到 `main` 且命中对应路径 | Web 压缩/JS 测试、TailRTC C 测试（ASan/UBSan）、Linux 构建与单测、macOS HostHTTPServerTests 等 |
| `release.yml`（Release） | 仅 `workflow_dispatch` 手动触发 | 出正式 Release（签名策略、版本号、notes 等在页面填写） |

说明：`build-windows.yml` 只在改动 `windows/**` 等路径时触发；纯 `linux/**` 改动不会触发 Windows 构建。需要时可以到 Actions 页面手动 `Run workflow`（`workflow_dispatch`）。

### 5. 查看运行状态与结果

浏览器打开：

```text
https://github.com/lgren/tailremote_ipv6/actions
```

- 点击最新的 **Build Windows (Unsigned)** 查看 Windows 构建进度；
- 点击 **CI Checks** 查看 Linux/macOS/TailRTC/Web 任务；
- 失败时点进失败的 Job，展开红色步骤查看日志。

也可以用 GitHub API 查询（无需登录，公开仓库）：

```powershell
curl.exe -s "https://api.github.com/repos/lgren/tailremote_ipv6/actions/runs?per_page=5"
```

### 6. 下载 Windows 构建产物

在对应 **Build Windows (Unsigned)** 运行页面底部的 **Artifacts** 下载：

- `windows-x64-unsigned-binaries`：`TailRemote.exe`、`TailRemote.Setup.exe` 等
- `windows-x64-unsigned-packages`：`TailRemote-<version>-windows-x64-setup.exe`、`.zip`

本地临时构建产物（不签名）：

```text
%LOCALAPPDATA%\TailRemoteBuild\build-x64\Release\TailRemote.exe
```

### 7. 发布正式版本（可选）

在 Actions 页面选择 **Release** → **Run workflow**，填写 `version`、`notes` 等。未签名时 Windows 相关选项保持 `external` + `draft=true`，避免发布未签名包。该工作流不会随普通 push 自动触发。

## 网络问题（本机曾遇到）

如果 `git push` 报：

```text
fatal: unable to access 'https://github.com/lgren/tailremote_ipv6.git/':
Failed to connect to github.com:443 ... Could not connect to server
```

说明 GitHub 网络不可达，不是代码/账号问题。处理方式：

```powershell
# 测试直连
curl.exe -I -m 10 https://github.com
```

- 如果使用 Clash 等代理（常见 HTTP 端口 7890）：

```powershell
git config --global http.proxy http://127.0.0.1:7890
curl.exe -x http://127.0.0.1:7890 -I -m 10 https://github.com   # 验证代理可用
git push origin main
```

- 如果是 SOCKS5（如 v2rayN 10808）：

```powershell
git config --global http.proxy socks5h://127.0.0.1:10808
```

- 也可以打开代理软件的 TUN / 系统全局模式，重开一个 PowerShell 窗口后再推送。
- 不用代理后取消配置：

```powershell
git config --global --unset http.proxy
```

如果 `git push` 卡在登录阶段，确认浏览器里的 GitHub 授权页面和邮件验证码（GitHub 新设备验证码）已经完成；登录和网络两个环节都通过后，推送才会成功并触发 Actions。
