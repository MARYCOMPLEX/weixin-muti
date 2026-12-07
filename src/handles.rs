use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::ptr;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use crate::winapi::*;

#[derive(Debug, Clone)]
pub struct TargetProcess {
    pub pid: u32,
    pub name: String,
    pub path: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct HandleMatch {
    pub pid: u32,
    pub process_name: String,
    pub handle_value: usize,
    pub object_type: String,
    pub name: String,
    pub is_single_instance_lock: bool,
}

#[derive(Debug, Default)]
pub struct InspectReport {
    pub processes: Vec<TargetProcess>,
    pub access_denied_pids: Vec<u32>,
    pub handles: Vec<HandleMatch>,
}

#[derive(Debug, Default)]
pub struct UnlockReport {
    pub processes_scanned: usize,
    pub access_denied_pids: Vec<u32>,
    pub closed: Vec<HandleMatch>,
    pub failed: Vec<(HandleMatch, u32)>,
}

/// 枚举当前运行的微信相关进程（Weixin.exe / WeChat.exe）
pub fn find_wechat_processes(extra_names: &[String]) -> Result<Vec<TargetProcess>, String> {
    let snap = SafeHandle::new(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) })
        .ok_or_else(|| format!("CreateToolhelp32Snapshot 失败，错误码: {}", unsafe { GetLastError() }))?;

    let mut targets: Vec<String> = vec!["weixin.exe".into(), "wechat.exe".into()];
    for n in extra_names {
        let lower = n.to_ascii_lowercase();
        if !targets.contains(&lower) {
            targets.push(lower);
        }
    }

    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as DWORD,
        cntUsage: 0,
        th32ProcessID: 0,
        th32DefaultHeapID: 0,
        th32ModuleID: 0,
        cntThreads: 0,
        th32ParentProcessID: 0,
        pcPriClassBase: 0,
        dwFlags: 0,
        szExeFile: [0; 260],
    };

    let mut result = Vec::new();
    let mut ok = unsafe { Process32FirstW(snap.raw(), &mut entry) };
    while ok != 0 {
        let name = wide_slice_to_string(&entry.szExeFile);
        if targets.contains(&name.to_ascii_lowercase()) {
            let pid = entry.th32ProcessID;
            let path = query_process_image_path(pid);
            result.push(TargetProcess { pid, name, path });
        }
        ok = unsafe { Process32NextW(snap.raw(), &mut entry) };
    }
    result.sort_by_key(|p| p.pid);
    Ok(result)
}

/// 一次性读取系统全局句柄快照（仅保留属于目标 PID 集合的句柄条目）
fn enumerate_handles_for_pids(
    pids: &HashSet<u32>,
) -> Result<Vec<SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX>, String> {
    let api = nt_api()?;
    let mut buf_size: usize = 4 * 1024 * 1024;
    let max_size: usize = 128 * 1024 * 1024;

    loop {
        let mut buf: Vec<u8> = vec![0u8; buf_size];
        let mut ret_len: u32 = 0;
        let status = unsafe {
            (api.query_system_information)(
                SYSTEM_EXTENDED_HANDLE_INFORMATION,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut ret_len,
            )
        };

        if status == STATUS_INFO_LENGTH_MISMATCH
            || status == STATUS_BUFFER_OVERFLOW
            || status == STATUS_BUFFER_TOO_SMALL
        {
            buf_size = (buf_size * 2).max(ret_len as usize + 1024 * 1024);
            if buf_size > max_size {
                return Err("系统句柄表过大，超出安全缓冲区上限".to_string());
            }
            continue;
        }
        if status != STATUS_SUCCESS {
            return Err(format!("NtQuerySystemInformation 失败: NTSTATUS 0x{:08X}", status as u32));
        }

        let header = unsafe { &*(buf.as_ptr() as *const SYSTEM_HANDLE_INFORMATION_EX) };
        let count = header.NumberOfHandles;
        let entry_offset = std::mem::offset_of!(SYSTEM_HANDLE_INFORMATION_EX, Handles);
        let entry_size = std::mem::size_of::<SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX>();
        let max_entries = buf.len().saturating_sub(entry_offset) / entry_size;
        let actual_count = count.min(max_entries);

        let entries_ptr = unsafe {
            buf.as_ptr().add(entry_offset) as *const SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX
        };
        let entries = unsafe { std::slice::from_raw_parts(entries_ptr, actual_count) };

        let mut filtered = Vec::new();
        for &e in entries {
            let pid = e.UniqueProcessId as u32;
            if pids.contains(&pid) {
                filtered.push(e);
            }
        }
        return Ok(filtered);
    }
}

fn query_object_type_name(handle: HANDLE) -> Option<String> {
    let api = nt_api().ok()?;
    let mut buf = vec![0u8; 1024];
    let mut ret_len = 0u32;
    let status = unsafe {
        (api.query_object)(
            handle,
            OBJECT_TYPE_INFORMATION,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            &mut ret_len,
        )
    };
    if status != STATUS_SUCCESS {
        return None;
    }
    let info = unsafe { &*(buf.as_ptr() as *const PUBLIC_OBJECT_TYPE_INFORMATION) };
    unsafe { unicode_string_to_string(&info.TypeName) }
}

fn query_object_name_direct(handle: HANDLE) -> Option<String> {
    let api = nt_api().ok()?;
    let mut buf = vec![0u8; 4096];
    let mut ret_len = 0u32;
    let status = unsafe {
        (api.query_object)(
            handle,
            OBJECT_NAME_INFORMATION,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            &mut ret_len,
        )
    };
    if status != STATUS_SUCCESS {
        return None;
    }
    let info = unsafe { &*(buf.as_ptr() as *const OBJECT_NAME_INFORMATION_STRUCT) };
    unsafe { unicode_string_to_string(&info.Name) }
}

/// 可复用的超时查询器，防止同步命名管道句柄在 GetFileType / GetFinalPathNameByHandleW 上挂起死锁
struct SafeFilePathQuerier {
    tx: mpsc::Sender<usize>,
    rx: mpsc::Receiver<Option<String>>,
}

impl SafeFilePathQuerier {
    fn new() -> Self {
        let (req_tx, req_rx) = mpsc::channel::<usize>();
        let (resp_tx, resp_rx) = mpsc::channel::<Option<String>>();

        thread::spawn(move || {
            while let Ok(raw_handle) = req_rx.recv() {
                // Worker 接管 dup 句柄所有权，确保在阻塞调用真正返回前不会发生 CloseHandle 竞态
                let owned = SafeHandle(raw_handle as HANDLE);
                let path = query_disk_file_path_blocking(owned.raw());
                drop(owned);
                if resp_tx.send(path).is_err() {
                    break;
                }
            }
        });

        Self {
            tx: req_tx,
            rx: resp_rx,
        }
    }

    fn query_disk_file_path(&mut self, handle: SafeHandle) -> Option<String> {
        let raw = handle.into_raw() as usize;
        if self.tx.send(raw).is_err() {
            *self = Self::new();
            let _ = self.tx.send(raw);
        }
        match self.rx.recv_timeout(Duration::from_millis(25)) {
            Ok(res) => res,
            Err(_) => {
                // 该句柄（多半是同步命名管道）阻塞，放弃当前 worker 线程并创建新 worker
                *self = Self::new();
                None
            }
        }
    }
}

fn query_disk_file_path_blocking(handle: HANDLE) -> Option<String> {
    let ftype = unsafe { GetFileType(handle) };
    if ftype != FILE_TYPE_DISK {
        return None;
    }
    let mut buf = vec![0u16; 1024];
    let len = unsafe {
        GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as DWORD, FILE_NAME_NORMALIZED)
    };
    if len == 0 || (len as usize) >= buf.len() {
        return None;
    }
    let raw = OsString::from_wide(&buf[..len as usize])
        .to_string_lossy()
        .into_owned();
    Some(raw.strip_prefix(r"\\?\").unwrap_or(&raw).to_string())
}

/// 判断一个内核句柄是否属于微信单实例锁（支持 3.x 和 4.x）
pub fn is_wechat_single_instance_lock(obj_type: &str, name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    match obj_type {
        "Mutant" => {
            // 注意：绝不匹配按微信号隔离的 `wxid_xxx_WeChat_Win_User_Identity_Mutex_Name`
            if lower.contains("user_identity_mutex") {
                return false;
            }
            // 微信 4.x: XWeChat_App_Instance_Identity_Mutex_Name / XWeChat_XWEB_Instance_Identity_Mutex_Name
            // 微信 3.x: _WeChat_App_Instance_Identity_Mutex_Name
            lower.contains("xwechat_app_instance_identity_mutex_name")
                || lower.contains("xwechat_xweb_instance_identity_mutex_name")
                || lower.contains("_wechat_app_instance_identity_mutex_name")
                || lower.contains("instance_identity_mutex")
                || ((lower.contains("wechat") || lower.contains("weixin"))
                    && lower.contains("instance")
                    && lower.contains("mutex"))
        }
        "File" => {
            // 微信 4.x 单实例目录锁文件，如 ...\xwechat\lock\lock.ini 或 ...\xwechat_files\...\lock.ini
            let is_lock_ini = lower.ends_with(r"\lock.ini") || lower.ends_with("/lock.ini");
            is_lock_ini
                && (lower.contains("xwechat") || lower.contains("weixin") || lower.contains("wechat"))
        }
        _ => false,
    }
}

/// 只读扫描微信进程所持有的关键句柄（不关闭任何句柄，对正在运行的微信零影响）
pub fn inspect_wechat_handles(
    include_all_mutants: bool,
    include_all_files: bool,
    extra_process_names: &[String],
) -> Result<InspectReport, String> {
    let processes = find_wechat_processes(extra_process_names)?;
    let mut report = InspectReport {
        processes: processes.clone(),
        ..Default::default()
    };
    if processes.is_empty() {
        return Ok(report);
    }

    let pid_map: HashMap<u32, String> = processes
        .iter()
        .map(|p| (p.pid, p.name.clone()))
        .collect();
    let pid_set: HashSet<u32> = pid_map.keys().copied().collect();

    let entries = enumerate_handles_for_pids(&pid_set)?;
    let mut entries_by_pid: HashMap<u32, Vec<SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX>> = HashMap::new();
    for e in entries {
        entries_by_pid
            .entry(e.UniqueProcessId as u32)
            .or_default()
            .push(e);
    }

    let mut type_cache: HashMap<u16, String> = HashMap::new();
    let mut file_querier = SafeFilePathQuerier::new();
    let current_proc = unsafe { GetCurrentProcess() };

    for proc_info in &processes {
        let proc_handle = match SafeHandle::new(unsafe {
            OpenProcess(PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION, 0, proc_info.pid)
        }) {
            Some(h) => h,
            None => {
                report.access_denied_pids.push(proc_info.pid);
                continue;
            }
        };

        let Some(proc_entries) = entries_by_pid.get(&proc_info.pid) else {
            continue;
        };

        for entry in proc_entries {
            // 若已知类型且不是 Mutant / File，则直接跳过，大幅提速
            if let Some(known_type) = type_cache.get(&entry.ObjectTypeIndex) {
                if known_type != "Mutant" && known_type != "File" {
                    continue;
                }
            }

            let mut dup_raw: HANDLE = ptr::null_mut();
            let dup_ok = unsafe {
                DuplicateHandle(
                    proc_handle.raw(),
                    entry.HandleValue as HANDLE,
                    current_proc,
                    &mut dup_raw,
                    0,
                    0,
                    DUPLICATE_SAME_ACCESS,
                )
            };
            if dup_ok == 0 {
                continue;
            }
            let Some(dup_handle) = SafeHandle::new(dup_raw) else {
                continue;
            };

            let obj_type = if let Some(t) = type_cache.get(&entry.ObjectTypeIndex) {
                t.clone()
            } else {
                let Some(t) = query_object_type_name(dup_handle.raw()) else {
                    continue;
                };
                type_cache.insert(entry.ObjectTypeIndex, t.clone());
                t
            };

            if obj_type == "Mutant" {
                if let Some(name) = query_object_name_direct(dup_handle.raw()) {
                    let is_lock = is_wechat_single_instance_lock("Mutant", &name);
                    if is_lock || include_all_mutants {
                        report.handles.push(HandleMatch {
                            pid: proc_info.pid,
                            process_name: proc_info.name.clone(),
                            handle_value: entry.HandleValue,
                            object_type: obj_type,
                            name,
                            is_single_instance_lock: is_lock,
                        });
                    }
                }
            } else if obj_type == "File" {
                // 使用带超时保护的 SafeFilePathQuerier（接管 dup_handle 所有权，无句柄竞态、不死锁、不漏 lock.ini）
                if let Some(path) = file_querier.query_disk_file_path(dup_handle) {
                    let is_lock = is_wechat_single_instance_lock("File", &path);
                    let lower_path = path.to_ascii_lowercase();
                    let interesting = is_lock
                        || (include_all_files
                            && (lower_path.contains("lock")
                                || lower_path.contains("xwechat")
                                || lower_path.contains("weixin")));
                    if interesting {
                        report.handles.push(HandleMatch {
                            pid: proc_info.pid,
                            process_name: proc_info.name.clone(),
                            handle_value: entry.HandleValue,
                            object_type: obj_type,
                            name: path,
                            is_single_instance_lock: is_lock,
                        });
                    }
                }
            }
        }
    }

    Ok(report)
}

/// 关闭所有已运行微信进程所持有的单实例互斥体 / lock.ini 句柄（绝不修改二进制、绝不注入 DLL）
pub fn unlock_single_instance_locks(extra_process_names: &[String]) -> Result<UnlockReport, String> {
    let inspect = inspect_wechat_handles(false, false, extra_process_names)?;
    let mut report = UnlockReport {
        processes_scanned: inspect.processes.len(),
        access_denied_pids: inspect.access_denied_pids,
        ..Default::default()
    };

    let targets: Vec<HandleMatch> = inspect
        .handles
        .into_iter()
        .filter(|h| h.is_single_instance_lock)
        .collect();

    if targets.is_empty() {
        return Ok(report);
    }

    let mut proc_handles: HashMap<u32, SafeHandle> = HashMap::new();
    let current_proc = unsafe { GetCurrentProcess() };

    for item in targets {
        let proc_h = match proc_handles.entry(item.pid) {
            std::collections::hash_map::Entry::Occupied(o) => o.into_mut(),
            std::collections::hash_map::Entry::Vacant(v) => {
                match SafeHandle::new(unsafe { OpenProcess(PROCESS_DUP_HANDLE, 0, item.pid) }) {
                    Some(h) => v.insert(h),
                    None => {
                        let err = unsafe { GetLastError() };
                        report.failed.push((item, err));
                        continue;
                    }
                }
            }
        };

        // 传入 NULL 作为 lpTargetHandle + DUPLICATE_CLOSE_SOURCE：官方文档定义的关闭源进程句柄标准用法
        let ok = unsafe {
            DuplicateHandle(
                proc_h.raw(),
                item.handle_value as HANDLE,
                current_proc,
                ptr::null_mut(),
                0,
                0,
                DUPLICATE_CLOSE_SOURCE,
            )
        };
        if ok != 0 {
            report.closed.push(item);
        } else {
            let err = unsafe { GetLastError() };
            report.failed.push((item, err));
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::is_wechat_single_instance_lock;

    #[test]
    fn matches_known_single_instance_locks() {
        assert!(is_wechat_single_instance_lock(
            "Mutant",
            r"\Sessions\2\BaseNamedObjects\XWeChat_XWEB_Instance_Identity_Mutex_Name"
        ));
        assert!(is_wechat_single_instance_lock(
            "Mutant",
            r"\Sessions\1\BaseNamedObjects\XWeChat_App_Instance_Identity_Mutex_Name"
        ));
        assert!(is_wechat_single_instance_lock(
            "Mutant",
            r"\Sessions\1\BaseNamedObjects\_WeChat_App_Instance_Identity_Mutex_Name"
        ));
        assert!(is_wechat_single_instance_lock(
            "File",
            r"C:\Users\alice\xwechat_files\all_users\sqlite\lock.ini"
        ));
        assert!(is_wechat_single_instance_lock(
            "File",
            r"C:\Users\alice\AppData\Roaming\Tencent\xwechat\lock\lock.ini"
        ));
    }

    #[test]
    fn ignores_per_account_and_normal_handles() {
        assert!(!is_wechat_single_instance_lock(
            "Mutant",
            r"\Sessions\2\BaseNamedObjects\wxid_example12345678_WeChat_Win_User_Identity_Mutex_Name"
        ));
        assert!(!is_wechat_single_instance_lock(
            "Mutant",
            r"\Sessions\2\BaseNamedObjects\XWechat_Win_Xplugin_Mutex"
        ));
        assert!(!is_wechat_single_instance_lock(
            "Mutant",
            r"\Sessions\2\BaseNamedObjects\xwechat_voice_input_process_lock"
        ));
        assert!(!is_wechat_single_instance_lock(
            "File",
            r"C:\Users\alice\xwechat_files\wxid_example12345678_0001\db_storage\message\message_0.db"
        ));
    }
}

