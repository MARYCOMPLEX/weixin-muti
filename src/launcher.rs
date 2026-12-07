use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::handles::{find_wechat_processes, unlock_single_instance_locks};
use crate::winapi::{
    AllowSetForegroundWindow, CREATE_NEW_PROCESS_GROUP, DETACHED_PROCESS, HKEY_CURRENT_USER,
    HKEY_LOCAL_MACHINE, bring_process_window_to_front, is_process_alive, read_reg_string,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchMode {
    /// 先释放已运行实例的单实例互斥体/文件锁，再拉起新实例（推荐，无需退出已登录微信）
    Unlock,
    /// 不操作任何句柄，直接并发启动多个进程（适用于当前无微信运行时的快速启动）
    Race,
}

#[derive(Debug, Clone)]
pub struct LaunchOptions {
    pub exe_override: Option<PathBuf>,
    pub count: usize,
    pub mode: LaunchMode,
    pub profile: Option<String>,
    pub wait_ms: u64,
}

/// 自动发现本机安装的微信可执行路径（优先微信 4.x Weixin.exe，其次旧版 3.x WeChat.exe）
pub fn detect_wechat_exe(override_path: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(p) = override_path {
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
        return Err(format!("指定的微信路径不存在: {}", p.display()));
    }

    // 1. 优先从已运行进程获取真实路径（最准确）
    if let Ok(procs) = find_wechat_processes(&[]) {
        for p in procs {
            if let Some(path) = p.path {
                if path.is_file() {
                    return Ok(path);
                }
            }
        }
    }

    // 2. 读取注册表（微信 4.x 与 3.x）
    let reg_candidates = [
        (HKEY_CURRENT_USER, r"Software\Tencent\Weixin", "InstallPath", "Weixin.exe"),
        (HKEY_LOCAL_MACHINE, r"SOFTWARE\Tencent\Weixin", "InstallPath", "Weixin.exe"),
        (HKEY_CURRENT_USER, r"Software\Tencent\WeChat", "InstallPath", "WeChat.exe"),
        (HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Tencent\WeChat", "InstallPath", "WeChat.exe"),
    ];
    for (root, subkey, val, exe_name) in reg_candidates {
        if let Some(dir) = read_reg_string(root, subkey, val) {
            let trimmed = dir.trim().trim_matches('"');
            let candidate = PathBuf::from(trimmed).join(exe_name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }

    // 3. 常见默认路径兜底
    let fallback_paths = [
        r"C:\Program Files\Tencent\Weixin\Weixin.exe",
        r"D:\Weixin\Weixin.exe",
        r"D:\Program Files\Tencent\Weixin\Weixin.exe",
        r"C:\Program Files (x86)\Tencent\WeChat\WeChat.exe",
        r"C:\Program Files\Tencent\WeChat\WeChat.exe",
    ];
    for raw in fallback_paths {
        let p = PathBuf::from(raw);
        if p.is_file() {
            return Ok(p);
        }
    }

    Err("未能自动找到 Weixin.exe / WeChat.exe，请使用 --exe \"你的路径\" 手动指定".to_string())
}

fn prepare_profile_dir(profile_name: &str) -> Result<PathBuf, String> {
    let sanitized: String = profile_name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect();
    if sanitized.is_empty() {
        return Err("profile 名称不能为空".to_string());
    }

    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("weixin-multi")
        .join("profiles")
        .join(sanitized);

    for sub in ["AppData", "LocalAppData", "Temp"] {
        let dir = base.join(sub);
        fs::create_dir_all(&dir)
            .map_err(|e| format!("创建 profile 目录失败 ({}): {}", dir.display(), e))?;
    }
    Ok(base)
}

fn spawn_one(exe: &Path, profile_root: Option<&Path>, profile_tag: Option<&str>) -> Result<u32, String> {
    let mut cmd = Command::new(exe);
    if let Some(parent) = exe.parent() {
        cmd.current_dir(parent);
    }
    // 脱离当前控制台并独立进程组，避免关闭启动器黑框时影响新微信或被遮挡
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);

    if let Some(root) = profile_root {
        let appdata = root.join("AppData");
        let local_appdata = root.join("LocalAppData");
        let temp = root.join("Temp");
        cmd.env("APPDATA", &appdata)
            .env("LOCALAPPDATA", &local_appdata)
            .env("TEMP", &temp)
            .env("TMP", &temp);
        if let Some(tag) = profile_tag {
            cmd.env("WEIXIN_MULTI_PROFILE", tag);
        }
    }

    let child = cmd
        .spawn()
        .map_err(|e| format!("启动 {} 失败: {}", exe.display(), e))?;
    let pid = child.id();
    unsafe {
        AllowSetForegroundWindow(pid);
    }
    Ok(pid)
}

/// 等待新微信窗口出现并尝试将其置顶到前台，返回 (是否存活, 是否找到并前置了可见窗口)
pub fn wait_and_focus_window(pid: u32, max_wait_ms: u64) -> (bool, bool) {
    let deadline = Instant::now() + Duration::from_millis(max_wait_ms.max(800));
    let mut focused = false;
    while Instant::now() < deadline {
        if !is_process_alive(pid) {
            return (false, false);
        }
        if bring_process_window_to_front(pid) {
            focused = true;
            break;
        }
        thread::sleep(Duration::from_millis(150));
    }
    (is_process_alive(pid), focused)
}

pub fn launch_instances(opts: &LaunchOptions) -> Result<(), String> {
    let exe = detect_wechat_exe(opts.exe_override.as_deref())?;
    println!("[INFO] 检测到微信程序: {}", exe.display());

    let count = opts.count.max(1);

    match opts.mode {
        LaunchMode::Race => {
            println!("[INFO] 使用并发启动模式 (race)，正在同时启动 {} 个实例...", count);
            for i in 0..count {
                let (profile_root, profile_tag) = if let Some(ref base_name) = opts.profile {
                    let tag = if count == 1 {
                        base_name.clone()
                    } else {
                        format!("{}_{}", base_name, i + 1)
                    };
                    let dir = prepare_profile_dir(&tag)?;
                    println!("[INFO] 实例 #{} 环境变量隔离目录: {}", i + 1, dir.display());
                    (Some(dir), Some(tag))
                } else {
                    (None, None)
                };
                let pid = spawn_one(&exe, profile_root.as_deref(), profile_tag.as_deref())?;
                println!("[OK]   已启动实例 #{} (PID={})", i + 1, pid);
            }
        }
        LaunchMode::Unlock => {
            for i in 0..count {
                // 每次启动新实例前，先扫描并释放已有微信进程的单实例锁
                let report = unlock_single_instance_locks(&[])?;
                if !report.access_denied_pids.is_empty() {
                    eprintln!(
                        "[WARN] 以下微信进程无法打开句柄 {:?}（可能以管理员权限运行，请以管理员身份重试）",
                        report.access_denied_pids
                    );
                }
                for h in &report.closed {
                    println!(
                        "[UNLOCK] 已释放 PID={} 的 {} 锁句柄 (0x{:X}): {}",
                        h.pid, h.object_type, h.handle_value, h.name
                    );
                }
                for (h, err) in &report.failed {
                    eprintln!(
                        "[WARN]   释放 PID={} 句柄 0x{:X} 失败 (错误码={}): {}",
                        h.pid, h.handle_value, err, h.name
                    );
                }

                let (profile_root, profile_tag) = if let Some(ref base_name) = opts.profile {
                    let tag = if count == 1 {
                        base_name.clone()
                    } else {
                        format!("{}_{}", base_name, i + 1)
                    };
                    let dir = prepare_profile_dir(&tag)?;
                    println!("[INFO] 实例 #{} 环境变量隔离目录: {}", i + 1, dir.display());
                    (Some(dir), Some(tag))
                } else {
                    (None, None)
                };

                let pid = spawn_one(&exe, profile_root.as_deref(), profile_tag.as_deref())?;
                println!("[OK]   已启动第 {}/{} 个新微信实例 (PID={})，正在等待登录窗口弹出...", i + 1, count, pid);

                let (alive, focused) = wait_and_focus_window(pid, opts.wait_ms);
                if !alive {
                    eprintln!(
                        "[WARN] 新实例 PID={} 启动后很快退出。若仍未弹出新窗口，请右键以管理员身份运行本程序，或先执行 inspect 查看新锁句柄。",
                        pid
                    );
                } else if focused {
                    println!("[OK]   新微信登录窗口已弹出并置顶 (PID={})", pid);
                } else {
                    println!(
                        "[OK]   新微信实例正在运行中 (PID={})，请留意桌面或任务栏/右下角微信图标。",
                        pid
                    );
                }

                // 如果还要继续开下一个实例，等待当前刚拉起的实例初始化出它的锁，再循环释放
                if i + 1 < count {
                    wait_until_lock_appears_or_timeout(opts.wait_ms);
                }
            }
        }
    }

    Ok(())
}

fn wait_until_lock_appears_or_timeout(max_wait_ms: u64) {
    let deadline = Instant::now() + Duration::from_millis(max_wait_ms.max(300));
    // 先等一小会儿让新进程完成初始化
    thread::sleep(Duration::from_millis(450));
    while Instant::now() < deadline {
        if let Ok(rep) = crate::handles::inspect_wechat_handles(false, false, &[]) {
            if rep.handles.iter().any(|h| h.is_single_instance_lock) {
                return;
            }
        }
        thread::sleep(Duration::from_millis(150));
    }
}
