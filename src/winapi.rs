#![allow(non_camel_case_types, non_snake_case, dead_code)]

use std::ffi::{OsStr, OsString, c_void};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;
use std::ptr;
use std::sync::OnceLock;

pub type HANDLE = *mut c_void;
pub type HMODULE = *mut c_void;
pub type HKEY = *mut c_void;
pub type BOOL = i32;
pub type DWORD = u32;
pub type NTSTATUS = i32;

pub const INVALID_HANDLE_VALUE: HANDLE = -1isize as HANDLE;
pub const TH32CS_SNAPPROCESS: DWORD = 0x0000_0002;
pub const PROCESS_DUP_HANDLE: DWORD = 0x0040;
pub const PROCESS_QUERY_LIMITED_INFORMATION: DWORD = 0x1000;
pub const DUPLICATE_CLOSE_SOURCE: DWORD = 0x0000_0001;
pub const DUPLICATE_SAME_ACCESS: DWORD = 0x0000_0002;

pub const SYSTEM_EXTENDED_HANDLE_INFORMATION: u32 = 64;
pub const OBJECT_NAME_INFORMATION: u32 = 1;
pub const OBJECT_TYPE_INFORMATION: u32 = 2;

pub const STATUS_SUCCESS: NTSTATUS = 0;
pub const STATUS_INFO_LENGTH_MISMATCH: NTSTATUS = 0xC000_0004u32 as i32;
pub const STATUS_BUFFER_OVERFLOW: NTSTATUS = 0x8000_0005u32 as i32;
pub const STATUS_BUFFER_TOO_SMALL: NTSTATUS = 0xC000_0023u32 as i32;

pub const FILE_TYPE_DISK: DWORD = 0x0001;
pub const FILE_NAME_NORMALIZED: DWORD = 0x0;

pub const HKEY_CURRENT_USER: HKEY = 0x8000_0001usize as HKEY;
pub const HKEY_LOCAL_MACHINE: HKEY = 0x8000_0002usize as HKEY;
pub const KEY_READ: DWORD = 0x0002_0019;
pub const REG_SZ: DWORD = 1;
pub const REG_EXPAND_SZ: DWORD = 2;
pub const ERROR_SUCCESS: i32 = 0;

#[repr(C)]
pub struct PROCESSENTRY32W {
    pub dwSize: DWORD,
    pub cntUsage: DWORD,
    pub th32ProcessID: DWORD,
    pub th32DefaultHeapID: usize,
    pub th32ModuleID: DWORD,
    pub cntThreads: DWORD,
    pub th32ParentProcessID: DWORD,
    pub pcPriClassBase: i32,
    pub dwFlags: DWORD,
    pub szExeFile: [u16; 260],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX {
    pub Object: *mut c_void,
    pub UniqueProcessId: usize,
    pub HandleValue: usize,
    pub GrantedAccess: u32,
    pub CreatorBackTraceIndex: u16,
    pub ObjectTypeIndex: u16,
    pub HandleAttributes: u32,
    pub Reserved: u32,
}

#[repr(C)]
pub struct SYSTEM_HANDLE_INFORMATION_EX {
    pub NumberOfHandles: usize,
    pub Reserved: usize,
    pub Handles: [SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX; 1],
}

#[repr(C)]
pub struct UNICODE_STRING {
    pub Length: u16,
    pub MaximumLength: u16,
    pub Buffer: *mut u16,
}

#[repr(C)]
pub struct OBJECT_NAME_INFORMATION_STRUCT {
    pub Name: UNICODE_STRING,
}

#[repr(C)]
pub struct PUBLIC_OBJECT_TYPE_INFORMATION {
    pub TypeName: UNICODE_STRING,
    pub Reserved: [u32; 22],
}

pub type NtQuerySystemInformationFn = unsafe extern "system" fn(
    SystemInformationClass: u32,
    SystemInformation: *mut c_void,
    SystemInformationLength: u32,
    ReturnLength: *mut u32,
) -> NTSTATUS;

pub type NtQueryObjectFn = unsafe extern "system" fn(
    Handle: HANDLE,
    ObjectInformationClass: u32,
    ObjectInformation: *mut c_void,
    ObjectInformationLength: u32,
    ReturnLength: *mut u32,
) -> NTSTATUS;

pub type HWND = *mut c_void;
pub type LPARAM = isize;
pub type WNDENUMPROC = Option<unsafe extern "system" fn(HWND, LPARAM) -> BOOL>;

pub const DETACHED_PROCESS: DWORD = 0x0000_0008;
pub const CREATE_NEW_PROCESS_GROUP: DWORD = 0x0000_0200;
pub const SW_SHOW: i32 = 5;
pub const SW_RESTORE: i32 = 9;
pub const STILL_ACTIVE: DWORD = 259;

#[link(name = "kernel32")]
unsafe extern "system" {
    pub fn GetLastError() -> DWORD;
    pub fn GetCurrentProcess() -> HANDLE;
    pub fn OpenProcess(dwDesiredAccess: DWORD, bInheritHandle: BOOL, dwProcessId: DWORD) -> HANDLE;
    pub fn CloseHandle(hObject: HANDLE) -> BOOL;
    pub fn GetExitCodeProcess(hProcess: HANDLE, lpExitCode: *mut DWORD) -> BOOL;
    pub fn DuplicateHandle(
        hSourceProcessHandle: HANDLE,
        hSourceHandle: HANDLE,
        hTargetProcessHandle: HANDLE,
        lpTargetHandle: *mut HANDLE,
        dwDesiredAccess: DWORD,
        bInheritHandle: BOOL,
        dwOptions: DWORD,
    ) -> BOOL;
    pub fn CreateToolhelp32Snapshot(dwFlags: DWORD, th32ProcessID: DWORD) -> HANDLE;
    pub fn Process32FirstW(hSnapshot: HANDLE, lppe: *mut PROCESSENTRY32W) -> BOOL;
    pub fn Process32NextW(hSnapshot: HANDLE, lppe: *mut PROCESSENTRY32W) -> BOOL;
    pub fn QueryFullProcessImageNameW(
        hProcess: HANDLE,
        dwFlags: DWORD,
        lpExeName: *mut u16,
        lpdwSize: *mut DWORD,
    ) -> BOOL;
    pub fn GetModuleHandleW(lpModuleName: *const u16) -> HMODULE;
    pub fn GetProcAddress(hModule: HMODULE, lpProcName: *const u8) -> *const c_void;
    pub fn GetFileType(hFile: HANDLE) -> DWORD;
    pub fn GetFinalPathNameByHandleW(
        hFile: HANDLE,
        lpszFilePath: *mut u16,
        cchFilePath: DWORD,
        dwFlags: DWORD,
    ) -> DWORD;
    pub fn GetConsoleProcessList(lpdwProcessList: *mut DWORD, dwProcessCount: DWORD) -> DWORD;
}

#[link(name = "user32")]
unsafe extern "system" {
    pub fn AllowSetForegroundWindow(dwProcessId: DWORD) -> BOOL;
    pub fn EnumWindows(lpEnumFunc: WNDENUMPROC, lParam: LPARAM) -> BOOL;
    pub fn GetWindowThreadProcessId(hWnd: HWND, lpdwProcessId: *mut DWORD) -> DWORD;
    pub fn IsWindowVisible(hWnd: HWND) -> BOOL;
    pub fn IsIconic(hWnd: HWND) -> BOOL;
    pub fn ShowWindow(hWnd: HWND, nCmdShow: i32) -> BOOL;
    pub fn SetForegroundWindow(hWnd: HWND) -> BOOL;
    pub fn BringWindowToTop(hWnd: HWND) -> BOOL;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    pub fn RegOpenKeyExW(
        hKey: HKEY,
        lpSubKey: *const u16,
        ulOptions: DWORD,
        samDesired: DWORD,
        phkResult: *mut HKEY,
    ) -> i32;
    pub fn RegQueryValueExW(
        hKey: HKEY,
        lpValueName: *const u16,
        lpReserved: *mut DWORD,
        lpType: *mut DWORD,
        lpData: *mut u8,
        lpcbData: *mut DWORD,
    ) -> i32;
    pub fn RegCloseKey(hKey: HKEY) -> i32;
}

pub struct SafeHandle(pub HANDLE);

impl SafeHandle {
    pub fn new(raw: HANDLE) -> Option<Self> {
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(raw))
        }
    }

    pub fn raw(&self) -> HANDLE {
        self.0
    }

    pub fn into_raw(self) -> HANDLE {
        let h = self.0;
        std::mem::forget(self);
        h
    }
}

impl Drop for SafeHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

pub struct NtApi {
    pub query_system_information: NtQuerySystemInformationFn,
    pub query_object: NtQueryObjectFn,
}

static NT_API: OnceLock<Result<NtApi, String>> = OnceLock::new();

pub fn nt_api() -> Result<&'static NtApi, String> {
    let res = NT_API.get_or_init(|| unsafe {
        let ntdll_name = to_wide("ntdll.dll");
        let hmod = GetModuleHandleW(ntdll_name.as_ptr());
        if hmod.is_null() {
            return Err("无法加载 ntdll.dll 模块".to_string());
        }
        let p_qsi = GetProcAddress(hmod, b"NtQuerySystemInformation\0".as_ptr());
        let p_qo = GetProcAddress(hmod, b"NtQueryObject\0".as_ptr());
        if p_qsi.is_null() || p_qo.is_null() {
            return Err("无法从 ntdll.dll 解析 NtQuerySystemInformation / NtQueryObject".to_string());
        }
        Ok(NtApi {
            query_system_information: std::mem::transmute(p_qsi),
            query_object: std::mem::transmute(p_qo),
        })
    });
    res.as_ref().map_err(|e| e.clone())
}

pub fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

pub fn wide_slice_to_string(slice: &[u16]) -> String {
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    OsString::from_wide(&slice[..end]).to_string_lossy().into_owned()
}

pub unsafe fn unicode_string_to_string(us: &UNICODE_STRING) -> Option<String> {
    if us.Length == 0 || us.Buffer.is_null() {
        return None;
    }
    let count = (us.Length / 2) as usize;
    let slice = unsafe { std::slice::from_raw_parts(us.Buffer, count) };
    Some(OsString::from_wide(slice).to_string_lossy().into_owned())
}

pub fn query_process_image_path(pid: u32) -> Option<PathBuf> {
    let proc_handle = SafeHandle::new(unsafe {
        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)
    })?;
    let mut buf = vec![0u16; 1024];
    let mut size = buf.len() as DWORD;
    let ok = unsafe { QueryFullProcessImageNameW(proc_handle.raw(), 0, buf.as_mut_ptr(), &mut size) };
    if ok != 0 && size > 0 {
        let s = OsString::from_wide(&buf[..size as usize]);
        Some(PathBuf::from(s))
    } else {
        None
    }
}

pub fn read_reg_string(root: HKEY, subkey: &str, value_name: &str) -> Option<String> {
    let subkey_w = to_wide(subkey);
    let value_w = to_wide(value_name);
    let mut hkey: HKEY = ptr::null_mut();
    let rc = unsafe { RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc != ERROR_SUCCESS || hkey.is_null() {
        return None;
    }
    struct RegGuard(HKEY);
    impl Drop for RegGuard {
        fn drop(&mut self) {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
    let _guard = RegGuard(hkey);

    let mut reg_type: DWORD = 0;
    let mut byte_len: DWORD = 0;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            value_w.as_ptr(),
            ptr::null_mut(),
            &mut reg_type,
            ptr::null_mut(),
            &mut byte_len,
        )
    };
    if rc != ERROR_SUCCESS || byte_len == 0 || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ) {
        return None;
    }

    let mut data = vec![0u8; byte_len as usize + 2];
    let mut actual_len = data.len() as DWORD;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            value_w.as_ptr(),
            ptr::null_mut(),
            &mut reg_type,
            data.as_mut_ptr(),
            &mut actual_len,
        )
    };
    if rc != ERROR_SUCCESS {
        return None;
    }
    let u16_len = (actual_len as usize) / 2;
    let mut wide = Vec::with_capacity(u16_len);
    for i in 0..u16_len {
        wide.push(u16::from_le_bytes([data[2 * i], data[2 * i + 1]]));
    }
    Some(wide_slice_to_string(&wide))
}

pub fn is_process_alive(pid: u32) -> bool {
    let Some(h) = SafeHandle::new(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) })
    else {
        return false;
    };
    let mut code: DWORD = 0;
    let ok = unsafe { GetExitCodeProcess(h.raw(), &mut code) };
    ok != 0 && code == STILL_ACTIVE
}

/// 尝试将指定 PID 的可见顶层窗口带到前台，避免新微信躲在后台被遮挡
pub fn bring_process_window_to_front(target_pid: u32) -> bool {
    struct SearchCtx {
        pid: u32,
        found: HWND,
    }

    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let ctx = unsafe { &mut *(lparam as *mut SearchCtx) };
        let mut win_pid: DWORD = 0;
        unsafe { GetWindowThreadProcessId(hwnd, &mut win_pid) };
        if win_pid == ctx.pid && unsafe { IsWindowVisible(hwnd) } != 0 {
            ctx.found = hwnd;
            return 0; // 找到后停止枚举
        }
        1
    }

    let mut ctx = SearchCtx {
        pid: target_pid,
        found: ptr::null_mut(),
    };
    unsafe {
        EnumWindows(Some(enum_cb), (&mut ctx as *mut SearchCtx) as LPARAM);
    }
    if !ctx.found.is_null() {
        unsafe {
            if IsIconic(ctx.found) != 0 {
                ShowWindow(ctx.found, SW_RESTORE);
            } else {
                ShowWindow(ctx.found, SW_SHOW);
            }
            BringWindowToTop(ctx.found);
            SetForegroundWindow(ctx.found);
        }
        true
    } else {
        false
    }
}
