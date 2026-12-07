# weixin-multi (Rust)

[![CI](https://github.com/MARYCOMPLEX/weixin-muti/actions/workflows/ci.yml/badge.svg)](https://github.com/MARYCOMPLEX/weixin-muti/actions/workflows/ci.yml)
[![Release](https://github.com/MARYCOMPLEX/weixin-muti/actions/workflows/release.yml/badge.svg)](https://github.com/MARYCOMPLEX/weixin-muti/releases)

无侵入、零外部依赖的 Windows 微信（4.x `Weixin.exe` & 3.x `WeChat.exe`）多开器与单实例锁诊断工具。

## 为什么只做「复制 exe + 环境变量 profile 隔离」不够？

通过本工具对 **微信 4.2.x** 运行时句柄的实测诊断，阻止多开的并非安装路径，而是两类跨路径锁：

1. **会话级内核互斥体（Mutant）**：
   `\Sessions\<id>\BaseNamedObjects\XWeChat_XWEB_Instance_Identity_Mutex_Name`（旧版 3.x 为 `_WeChat_App_Instance_Identity_Mutex_Name`）  
   它挂在当前 Windows 登录会话的对象命名空间下，与 `.exe` 路径、目录拷贝和普通环境变量无关。
2. **数据目录文件锁（File）**：
   `...\xwechat_files\all_users\sqlite\lock.ini`  
   微信通过注册表与 Windows KnownFolders 定位数据根目录，不随复制 `.exe` 改变；同时每个登录的微信号本身已按 `wxid_xxx` 分目录独立存放聊天数据库，且由独立的 `wxid_xxx_WeChat_Win_User_Identity_Mutex_Name` 防止同一账号重复登录损坏本地库。

因此本工具采取**纯用户态、无侵入**方式：
- **不修改** `Weixin.exe` 或任何 DLL；
- **不注入** DLL，不 Hook 内存；
- 仅使用 Windows 原生 API（`NtQuerySystemInformation` + `DuplicateHandle(DUPLICATE_CLOSE_SOURCE)`）精准释放上述两类单实例锁句柄，**保留账号级锁与全部业务数据库句柄**，随后正常拉起官方原版 `Weixin.exe`。

## 下载预编译版本

直接前往 [Releases 页面](https://github.com/MARYCOMPLEX/weixin-muti/releases) 下载 `weixin-multi-*-windows-x86_64.exe`（单文件绿色版，双击即用）。

## 本地编译

需要 Rust（Edition 2024，Windows MSVC 工具链）：

```powershell
cargo test
cargo build --release
```

编译产物：`target\release\weixin-multi.exe`。

## 使用方法

```powershell
# 1. 已登录 1 个微信时，直接再多开 1 个登录窗口（也可直接双击 exe）
.\weixin-multi.exe

# 2. 一次性连续新开 2 个微信登录窗口
.\weixin-multi.exe -n 2

# 3. 只读诊断：查看当前运行微信持有哪些单实例锁（不影响正在使用的微信）
.\weixin-multi.exe inspect

# 4. 仅释放当前单实例锁（随后手动点桌面微信图标也能开新窗口）
.\weixin-multi.exe unlock

# 5. 无微信运行时，纯并发拉起 2 个实例（不触碰任何句柄）
.\weixin-multi.exe --mode race -n 2

# 6. 可选：为新实例创建独立的环境变量缓存目录（APPDATA/LOCALAPPDATA/TEMP）
.\weixin-multi.exe --profile work
```

## CI 与自动发布

- **持续集成（`.github/workflows/ci.yml`）**：每次推送到 `main` 或发起 PR 时自动在 `windows-latest` 上运行单元测试、编译 release 可执行文件并上传构建产物。
- **自动发布（`.github/workflows/release.yml`）**：推送 `v*` 格式标签时自动编译打包 `.exe`、`.zip` 及 `SHA256SUMS.txt` 并发布到 GitHub Releases，也支持在 Actions 页面手动点击 `Run workflow` 发布：
  ```powershell
  git tag v0.1.1
  git push origin v0.1.1
  ```
