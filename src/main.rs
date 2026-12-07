mod handles;
mod launcher;
mod winapi;

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use handles::{inspect_wechat_handles, unlock_single_instance_locks};
use launcher::{LaunchMode, LaunchOptions, detect_wechat_exe, launch_instances};

fn print_help() {
    println!(
        r#"weixin-multi - Windows 微信无侵入多开器 & 锁句柄诊断工具（支持微信 4.x / 3.x）

原理说明：
  不修改 Weixin.exe 文件、不注入 DLL、不 Hook 内存。
  通过 Windows 原生 NT API 精准释放当前用户已运行微信进程的单实例互斥体（Mutex）与
  lock.ini 文件锁句柄，随后正常启动新的 Weixin.exe 实例（无需退出已登录的微信）。

用法：
  weixin-multi.exe [命令] [选项]

命令：
  launch （默认，直接双击即可）  释放单实例锁并启动新的微信窗口
  inspect                       只读诊断：查看当前微信进程持有的单实例互斥体与锁文件
  unlock                        仅释放单实例锁，不自动启动新窗口
  help                          显示帮助信息

常用选项：
  -n, --count <数量>            本次要新开几个微信窗口（默认: 1）
  --mode <unlock|race>          启动模式：unlock（默认，随时追加多开）或 race（并发启动）
  --exe <路径>                  手动指定 Weixin.exe / WeChat.exe 路径（默认自动从注册表发现）
  --profile <名称>              可选：为新实例创建独立的环境变量缓存目录（APPDATA/LOCALAPPDATA/TEMP）
  --wait-ms <毫秒>              连续启动多个实例时等待每个实例初始化的最长时间（默认: 3500）
  --all-mutants                 仅 inspect：列出微信进程所有的命名 Mutant（互斥体）
  --all-files                   仅 inspect：列出微信进程中与 lock/xwechat/weixin 相关的磁盘文件句柄

示例：
  weixin-multi.exe                     # 已有微信在跑时，直接再开 1 个新登录窗口
  weixin-multi.exe -n 2                # 一次性连续新开 2 个微信登录窗口
  weixin-multi.exe inspect             # 只读检查本机微信 4.x 实际持有哪些单实例锁
  weixin-multi.exe inspect --all-mutants
  weixin-multi.exe --mode race -n 2    # 当前无微信运行时，纯并发双开（不操作句柄）
"#
    );
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();

    let mut subcommand = "launch".to_string();
    let mut start_idx = 0usize;
    if let Some(first) = args.first() {
        match first.as_str() {
            "launch" | "inspect" | "unlock" | "help" | "-h" | "--help" => {
                subcommand = first.clone();
                start_idx = 1;
            }
            _ => {}
        }
    }

    if matches!(subcommand.as_str(), "help" | "-h" | "--help") {
        print_help();
        return Ok(());
    }

    let mut exe_override: Option<PathBuf> = None;
    let mut count: usize = 1;
    let mut mode = LaunchMode::Unlock;
    let mut profile: Option<String> = None;
    let mut wait_ms: u64 = 3500;
    let mut all_mutants = false;
    let mut all_files = false;

    let mut i = start_idx;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            "-n" | "--count" => {
                i += 1;
                let v = args.get(i).ok_or("缺少 --count 参数值")?;
                count = v.parse::<usize>().map_err(|_| format!("无效的数量: {}", v))?;
                if count == 0 || count > 20 {
                    return Err("数量范围需在 1 ~ 20 之间".to_string());
                }
            }
            "--mode" => {
                i += 1;
                let v = args.get(i).ok_or("缺少 --mode 参数值")?;
                mode = match v.to_ascii_lowercase().as_str() {
                    "unlock" => LaunchMode::Unlock,
                    "race" => LaunchMode::Race,
                    _ => return Err(format!("不支持的模式: {}（可选: unlock / race）", v)),
                };
            }
            "--exe" => {
                i += 1;
                let v = args.get(i).ok_or("缺少 --exe 参数值")?;
                exe_override = Some(PathBuf::from(v));
            }
            "--profile" => {
                i += 1;
                let v = args.get(i).ok_or("缺少 --profile 参数值")?;
                profile = Some(v.clone());
            }
            "--wait-ms" => {
                i += 1;
                let v = args.get(i).ok_or("缺少 --wait-ms 参数值")?;
                wait_ms = v.parse::<u64>().map_err(|_| format!("无效的毫秒数: {}", v))?;
            }
            "--all-mutants" => all_mutants = true,
            "--all-files" => all_files = true,
            other => {
                return Err(format!("未知参数: {}（使用 --help 查看用法）", other));
            }
        }
        i += 1;
    }

    match subcommand.as_str() {
        "inspect" => {
            if let Ok(exe) = detect_wechat_exe(exe_override.as_deref()) {
                println!("[INFO] 自动探测到微信路径: {}", exe.display());
            }
            let report = inspect_wechat_handles(all_mutants, all_files, &[])?;
            println!("[INFO] 当前运行中的微信进程 ({} 个):", report.processes.len());
            for p in &report.processes {
                println!(
                    "  - PID={:<6} {}  ({})",
                    p.pid,
                    p.name,
                    p.path
                        .as_ref()
                        .map(|d| d.display().to_string())
                        .unwrap_or_else(|| "路径未知".to_string())
                );
            }
            if !report.access_denied_pids.is_empty() {
                println!(
                    "[WARN] 无法访问的进程 PID: {:?}（可能需要管理员权限）",
                    report.access_denied_pids
                );
            }
            println!();
            if report.handles.is_empty() {
                println!("[INFO] 未发现匹配的单实例锁句柄（可加 --all-mutants --all-files 查看更多）");
            } else {
                println!("[INFO] 发现 {} 个相关句柄:", report.handles.len());
                for h in &report.handles {
                    let tag = if h.is_single_instance_lock {
                        "[单实例锁]"
                    } else {
                        "[普通句柄]"
                    };
                    println!(
                        "  {} PID={:<6} ({}) {:<6} Handle=0x{:04X}  {}",
                        tag, h.pid, h.process_name, h.object_type, h.handle_value, h.name
                    );
                }
            }
            Ok(())
        }
        "unlock" => {
            let report = unlock_single_instance_locks(&[])?;
            println!("[INFO] 已扫描 {} 个微信进程", report.processes_scanned);
            if !report.access_denied_pids.is_empty() {
                eprintln!(
                    "[WARN] 以下进程访问被拒绝 {:?}（可能需要管理员权限）",
                    report.access_denied_pids
                );
            }
            if report.closed.is_empty() {
                println!("[INFO] 未找到需要释放的单实例锁句柄（可能已释放或无微信运行）");
            } else {
                for h in &report.closed {
                    println!(
                        "[UNLOCK] 已释放 PID={} 的 {} 锁句柄 (0x{:X}): {}",
                        h.pid, h.object_type, h.handle_value, h.name
                    );
                }
            }
            for (h, err) in &report.failed {
                eprintln!(
                    "[WARN] 释放失败 PID={} Handle=0x{:X} 错误码={}: {}",
                    h.pid, h.handle_value, err, h.name
                );
            }
            Ok(())
        }
        "launch" => launch_instances(&LaunchOptions {
            exe_override,
            count,
            mode,
            profile,
            wait_ms,
        }),
        _ => unreachable!(),
    }
}

fn launched_from_explorer() -> bool {
    let mut pids = [0u32; 4];
    let count = unsafe { winapi::GetConsoleProcessList(pids.as_mut_ptr(), pids.len() as u32) };
    count == 1
}

fn main() -> ExitCode {
    let from_explorer = launched_from_explorer();
    let res = run();
    let exit_code = match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("[ERROR] {}", e);
            ExitCode::FAILURE
        }
    };

    // 如果是从资源管理器直接双击启动，停住窗口显示完整结果，避免黑框一闪而过被误以为闪退
    if from_explorer {
        println!();
        println!("操作已结束，按回车键关闭此窗口...");
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
    }

    exit_code
}
