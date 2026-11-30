//! Windows service management (SCM) FFI (RIL-035 machine batch) —
//! advapi32 dynamic resolution
//! (`LoadLibraryW`/`GetProcAddress`, same discipline as
//! [`super::win_tun`]/
//! [`super::win_owner_ffi`]: any missing export fails the whole thing, no
//! windows-sys/winapi dependency).
//!
//! **Server side**: `StartServiceCtrlDispatcherW` blocking main loop +
//! `RegisterServiceCtrlHandlerExW` (SERVICE_CONTROL_STOP/SHUTDOWN sets
//! the stop flag) + `SetServiceStatus`
//! (START_PENDING→RUNNING→STOPPED).
//! The service body is injected via `run_service` (runs once on the
//! service thread, then idles until stop);
//! `StartServiceW` arguments arrive in `ServiceRun.args` (an SCM crash
//! restart passes no arguments — the service distinguishes the
//! "apply-route" and "pure recovery" states by this).
//! **Client side** (administrator session assembly surface):
//! `OpenSCManagerW`/`CreateServiceW`
//! (WIN32_OWN_PROCESS + DEMAND_START)/`StartServiceW`/
//! `QueryServiceStatusEx` (SC_STATUS_PROCESS_INFO carries dwProcessId —
//! the crash test locates by pid, do not kill itself by image name)/
//! `ControlService`(STOP)/
//! `DeleteService`/`ChangeServiceConfig2W`(FAILURE_ACTIONS —
//! SC_ACTION_RESTART, the real-machine "service crash → SCM auto restart
//! → recovery" closed-loop surface).
//!
//! Contract: this module only covers the SCM lifecycle surface, no
//! business logic; recovery semantics
//! (`recover_windows`/`win_journaling_executor`/
//! `handle_network_event_windows`) live in [`super::win_recovery`],
//! assembly in `examples/win_service_probe.rs`.

use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

// —— Constants (winnt.h / winsvc.h) ——
pub const SC_MANAGER_ALL_ACCESS: u32 = 0xF003F;
pub const SERVICE_ALL_ACCESS: u32 = 0xF01FF;
pub const SERVICE_WIN32_OWN_PROCESS: u32 = 0x10;
pub const SERVICE_DEMAND_START: u32 = 0x3;
pub const SERVICE_ERROR_NORMAL: u32 = 0x1;
pub const SERVICE_STOPPED: u32 = 1;
pub const SERVICE_START_PENDING: u32 = 2;
pub const SERVICE_RUNNING: u32 = 4;
pub const SERVICE_STOP_PENDING: u32 = 5;
pub const SERVICE_ACCEPT_STOP: u32 = 0x1;
pub const SERVICE_ACCEPT_SHUTDOWN: u32 = 0x4;
pub const SERVICE_CONTROL_STOP: u32 = 0x1;
pub const SERVICE_CONTROL_SHUTDOWN: u32 = 0x5;
pub const SERVICE_CONTROL_INTERROGATE: u32 = 0x4;
/// SC_STATUS_PROCESS_INFO (QueryServiceStatusEx info level)
pub const SC_STATUS_PROCESS_INFO: u32 = 0;
pub const SERVICE_CONFIG_FAILURE_ACTIONS: u32 = 2;
pub const SC_ACTION_RESTART: u32 = 1;
pub const NO_ERROR: u32 = 0;

// kernel32 (shared dynamic-resolution base)
extern "system" {
    fn LoadLibraryW(lpwstring: *const u16) -> *mut c_void;
    fn GetProcAddress(hmodule: *mut c_void, lpprocname: *const u8) -> *mut c_void;
    fn GetLastError() -> u32;
}

/// SERVICE_STATUS (winsvc.h, 8×u32)
#[repr(C)]
pub struct ServiceStatus {
    pub service_type: u32,
    pub current_state: u32,
    pub controls_accepted: u32,
    pub win32_exit_code: u32,
    pub service_specific_exit_code: u32,
    pub check_point: u32,
    pub wait_hint: u32,
}

/// SERVICE_STATUS_PROCESS (9×u32; dwProcessId lets the crash test locate
/// by pid)
#[repr(C)]
pub struct ServiceStatusProcess {
    pub base: ServiceStatus,
    pub process_id: u32,
    pub service_flags: u32,
}

/// SC_ACTION (winsvc.h)
#[repr(C)]
pub struct ScAction {
    pub action: u32,
    pub delay: u32,
}

/// SERVICE_FAILURE_ACTIONSW (winsvc.h; lpsaActions points at an ScAction
/// array)
#[repr(C)]
pub struct ServiceFailureActionsW {
    pub reset_period: u32,
    pub reboot_msg: *mut u16,
    pub command: *mut u16,
    pub actions: u32,
    pub action_array: *mut ScAction,
}

/// SERVICE_TABLE_ENTRYW (winsvc.h; the final entry's name=NULL
/// terminates)
#[repr(C)]
pub struct ServiceTableEntryW {
    pub name: *const u16,
    pub service_main: Option<ServiceMainFn>,
}

pub type ServiceMainFn = unsafe extern "system" fn(u32, *mut *mut u16);
pub type HandlerExFn = unsafe extern "system" fn(u32, u32, *mut c_void, *mut c_void) -> u32;
type ServiceStatusHandle = *mut c_void;

// advapi32 exported function pointer shapes (same style as win_owner_ffi:
// named aliases shared by struct fields and transmute turbofish — clippy
// missing_transmute_annotations)
type OpenScManagerFn = unsafe extern "system" fn(*const u16, *const u16, u32) -> *mut c_void;
type OpenServiceFn = unsafe extern "system" fn(*mut c_void, *const u16, u32) -> *mut c_void;
type CreateServiceFn = unsafe extern "system" fn(
    *mut c_void,
    *const u16,
    *const u16,
    u32,
    u32,
    u32,
    u32,
    *const u16,
    *const u16,
    *mut u32,
    *const u16,
    *const u16,
    *const u16,
) -> *mut c_void;
type StartServiceFn = unsafe extern "system" fn(*mut c_void, u32, *const *const u16) -> i32;
type ControlServiceFn = unsafe extern "system" fn(*mut c_void, u32, *mut ServiceStatus) -> i32;
type DeleteServiceFn = unsafe extern "system" fn(*mut c_void) -> i32;
type QueryStatusExFn =
    unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32, *mut u32) -> i32;
type CloseServiceHandleFn = unsafe extern "system" fn(*mut c_void) -> i32;
type ChangeServiceConfig2Fn = unsafe extern "system" fn(*mut c_void, u32, *mut c_void) -> i32;
type StartServiceCtrlDispatcherFn = unsafe extern "system" fn(*mut ServiceTableEntryW) -> i32;
type RegisterServiceCtrlHandlerFn =
    unsafe extern "system" fn(*const u16, HandlerExFn, *mut c_void) -> ServiceStatusHandle;
type SetServiceStatusFn = unsafe extern "system" fn(ServiceStatusHandle, *mut ServiceStatus) -> i32;

/// advapi32 export set (dynamically resolved via LoadLibraryW; any
/// missing = Err)
#[derive(Clone, Copy)]
struct AdvapiFns {
    open_sc_manager: OpenScManagerFn,
    open_service: OpenServiceFn,
    create_service: CreateServiceFn,
    start_service: StartServiceFn,
    control_service: ControlServiceFn,
    delete_service: DeleteServiceFn,
    query_status_ex: QueryStatusExFn,
    close_service_handle: CloseServiceHandleFn,
    change_service_config2: ChangeServiceConfig2Fn,
    start_service_ctrl_dispatcher: StartServiceCtrlDispatcherFn,
    register_service_ctrl_handler: RegisterServiceCtrlHandlerFn,
    set_service_status: SetServiceStatusFn,
}

static ADVAPI32: OnceLock<Result<AdvapiFns, String>> = OnceLock::new();

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn advapi32() -> &'static Result<AdvapiFns, String> {
    ADVAPI32.get_or_init(|| unsafe {
        let lib = LoadLibraryW(wide("advapi32.dll").as_ptr());
        if lib.is_null() {
            return Err(format!("LoadLibraryW(advapi32.dll) err={}", GetLastError()));
        }
        let lookup = |name: &[u8]| -> Result<*mut c_void, String> {
            let f = GetProcAddress(lib, name.as_ptr());
            if f.is_null() {
                Err(format!(
                    "advapi32 export missing: {}",
                    String::from_utf8_lossy(name)
                ))
            } else {
                Ok(f)
            }
        };
        macro_rules! cast {
            ($name:literal, $ty:ty) => {
                std::mem::transmute::<*mut c_void, $ty>(lookup($name)?)
            };
        }
        Ok(AdvapiFns {
            open_sc_manager: cast!(b"OpenSCManagerW\0", OpenScManagerFn),
            open_service: cast!(b"OpenServiceW\0", OpenServiceFn),
            create_service: cast!(b"CreateServiceW\0", CreateServiceFn),
            start_service: cast!(b"StartServiceW\0", StartServiceFn),
            control_service: cast!(b"ControlService\0", ControlServiceFn),
            delete_service: cast!(b"DeleteService\0", DeleteServiceFn),
            query_status_ex: cast!(b"QueryServiceStatusEx\0", QueryStatusExFn),
            close_service_handle: cast!(b"CloseServiceHandle\0", CloseServiceHandleFn),
            change_service_config2: cast!(b"ChangeServiceConfig2W\0", ChangeServiceConfig2Fn),
            start_service_ctrl_dispatcher: cast!(
                b"StartServiceCtrlDispatcherW\0",
                StartServiceCtrlDispatcherFn
            ),
            register_service_ctrl_handler: cast!(
                b"RegisterServiceCtrlHandlerExW\0",
                RegisterServiceCtrlHandlerFn
            ),
            set_service_status: cast!(b"SetServiceStatus\0", SetServiceStatusFn),
        })
    })
}

// —— Client side ——

/// SCM connection (OpenSCManagerW; Drop closes)
pub struct ScmClient {
    handle: *mut c_void,
}

impl ScmClient {
    pub fn open() -> Result<Self, String> {
        let fns = advapi32().as_ref().map_err(|e| e.clone())?;
        let h = unsafe { (fns.open_sc_manager)(ptr::null(), ptr::null(), SC_MANAGER_ALL_ACCESS) };
        if h.is_null() {
            Err(format!("OpenSCManagerW err={}", unsafe { GetLastError() }))
        } else {
            Ok(Self { handle: h })
        }
    }

    /// Create a service (WIN32_OWN_PROCESS + DEMAND_START, LocalSystem).
    /// `bin_path` is the verbatim ImagePath (paths with spaces must be
    /// quoted by the caller); already exists=Err (1073), the caller checks
    /// first, then creates.
    pub fn create_service(
        &self,
        name: &str,
        display: &str,
        bin_path: &str,
    ) -> Result<ServiceHandle, String> {
        let fns = advapi32().as_ref().map_err(|e| e.clone())?;
        let n = wide(name);
        let d = wide(display);
        let b = wide(bin_path);
        let h = unsafe {
            (fns.create_service)(
                self.handle,
                n.as_ptr(),
                d.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_DEMAND_START,
                SERVICE_ERROR_NORMAL,
                b.as_ptr(),
                ptr::null(),     // lpLoadOrderGroup
                ptr::null_mut(), // lpdwTagId
                ptr::null(),     // lpDependencies
                ptr::null(),     // lpServiceStartName (=LocalSystem)
                ptr::null(),     // lpPassword
            )
        };
        if h.is_null() {
            Err(format!("CreateServiceW({name}) err={}", unsafe {
                GetLastError()
            }))
        } else {
            Ok(ServiceHandle {
                handle: h,
                name: name.to_string(),
            })
        }
    }

    /// Open an existing service (not found=Err 1060)
    pub fn open_service(&self, name: &str) -> Result<ServiceHandle, String> {
        let fns = advapi32().as_ref().map_err(|e| e.clone())?;
        let n = wide(name);
        let h = unsafe { (fns.open_service)(self.handle, n.as_ptr(), SERVICE_ALL_ACCESS) };
        if h.is_null() {
            Err(format!("OpenServiceW({name}) err={}", unsafe {
                GetLastError()
            }))
        } else {
            Ok(ServiceHandle {
                handle: h,
                name: name.to_string(),
            })
        }
    }

    /// Whether the service is registered (OpenService criterion)
    pub fn service_exists(&self, name: &str) -> bool {
        self.open_service(name).is_ok()
    }
}

impl Drop for ScmClient {
    fn drop(&mut self) {
        if let Ok(fns) = advapi32() {
            if !self.handle.is_null() {
                unsafe { (fns.close_service_handle)(self.handle) };
            }
        }
    }
}

/// Service handle (lifecycle operations; Drop closes)
pub struct ServiceHandle {
    handle: *mut c_void,
    name: String,
}

impl ServiceHandle {
    /// Start with arguments (`args` → ServiceMain argv[1..]; an SCM
    /// failure restart passes no arguments)
    pub fn start(&self, args: &[&str]) -> Result<(), String> {
        let fns = advapi32().as_ref().map_err(|e| e.clone())?;
        let wide_args: Vec<Vec<u16>> = args.iter().map(|s| wide(s)).collect();
        let ptrs: Vec<*const u16> = wide_args.iter().map(|v| v.as_ptr()).collect();
        let ok = unsafe {
            (fns.start_service)(
                self.handle,
                ptrs.len() as u32,
                if ptrs.is_empty() {
                    ptr::null()
                } else {
                    ptrs.as_ptr()
                },
            )
        };
        if ok == 0 {
            Err(format!("StartServiceW({}) err={}", self.name, unsafe {
                GetLastError()
            }))
        } else {
            Ok(())
        }
    }

    pub fn query_state(&self) -> Result<u32, String> {
        Ok(self.query_status_process()?.base.current_state)
    }

    /// QueryServiceStatusEx(SC_STATUS_PROCESS_INFO): state + process pid
    pub fn query_status_process(&self) -> Result<ServiceStatusProcess, String> {
        let fns = advapi32().as_ref().map_err(|e| e.clone())?;
        let mut buf: ServiceStatusProcess = unsafe { std::mem::zeroed() };
        let mut needed = 0u32;
        let ok = unsafe {
            (fns.query_status_ex)(
                self.handle,
                SC_STATUS_PROCESS_INFO,
                &mut buf as *mut _ as *mut c_void,
                std::mem::size_of::<ServiceStatusProcess>() as u32,
                &mut needed,
            )
        };
        if ok == 0 {
            Err(format!(
                "QueryServiceStatusEx({}) err={}",
                self.name,
                unsafe { GetLastError() }
            ))
        } else {
            Ok(buf)
        }
    }

    /// Stop (SERVICE_CONTROL_STOP; err 1062=already stopped)
    pub fn stop(&self) -> Result<(), String> {
        let fns = advapi32().as_ref().map_err(|e| e.clone())?;
        let mut status: ServiceStatus = unsafe { std::mem::zeroed() };
        let ok = unsafe { (fns.control_service)(self.handle, SERVICE_CONTROL_STOP, &mut status) };
        if ok == 0 {
            Err(format!(
                "ControlService(STOP, {}) err={}",
                self.name,
                unsafe { GetLastError() }
            ))
        } else {
            Ok(())
        }
    }

    /// Failure action = restart (5s delay; reset_period 1d) — the switch
    /// behind the "service crash → SCM auto restart" closed loop
    pub fn set_restart_on_failure(&self) -> Result<(), String> {
        let fns = advapi32().as_ref().map_err(|e| e.clone())?;
        let mut action = ScAction {
            action: SC_ACTION_RESTART,
            delay: 5000,
        };
        let mut fail = ServiceFailureActionsW {
            reset_period: 86400,
            reboot_msg: ptr::null_mut(),
            command: ptr::null_mut(),
            actions: 1,
            action_array: &mut action,
        };
        let ok = unsafe {
            (fns.change_service_config2)(
                self.handle,
                SERVICE_CONFIG_FAILURE_ACTIONS,
                &mut fail as *mut _ as *mut c_void,
            )
        };
        if ok == 0 {
            Err(format!(
                "ChangeServiceConfig2W(failure, {}) err={}",
                self.name,
                unsafe { GetLastError() }
            ))
        } else {
            Ok(())
        }
    }

    /// Mark for deletion (the name disappears once all handles are closed +
    /// the process exits)
    pub fn delete(&self) -> Result<(), String> {
        let fns = advapi32().as_ref().map_err(|e| e.clone())?;
        let ok = unsafe { (fns.delete_service)(self.handle) };
        if ok == 0 {
            Err(format!("DeleteService({}) err={}", self.name, unsafe {
                GetLastError()
            }))
        } else {
            Ok(())
        }
    }
}

impl Drop for ServiceHandle {
    fn drop(&mut self) {
        if let Ok(fns) = advapi32() {
            if !self.handle.is_null() {
                unsafe { (fns.close_service_handle)(self.handle) };
            }
        }
    }
}

// —— Server side ——

/// Service run context (handed to the body on the service thread)
pub struct ServiceRun {
    /// STOP/SHUTDOWN controls set this; body and main loop exit on it
    pub stop: Arc<AtomicBool>,
    /// StartServiceW arguments (argv[1..]); an SCM crash restart = empty
    pub args: Vec<String>,
}

type ServiceBody = Box<dyn FnOnce(&ServiceRun) + Send>;
static RUN: OnceLock<Mutex<Option<ServiceBody>>> = OnceLock::new();
static STOP_FLAG: OnceLock<Arc<AtomicBool>> = OnceLock::new();

/// Server entry: registers a single-service dispatch table and blocks
/// until stop. The body runs once on the service thread (recovery /
/// route installation etc.), then this function idles polling the stop
/// flag and reports STOPPED once STOP/SHUTDOWN arrives. Called outside an
/// SCM context = Err (the dispatcher cannot start, err 1063).
pub fn run_service(name: &str, body: ServiceBody) -> Result<(), String> {
    let fns = advapi32().as_ref().map_err(|e| e.clone())?;
    if RUN.get().is_some() {
        return Err("run_service: already initialized".into());
    }
    let _ = RUN.set(Mutex::new(Some(body)));
    let _ = STOP_FLAG.set(Arc::new(AtomicBool::new(false)));

    // The name string must outlive the dispatcher call — bind it, do not
    // use a temporary (the table holds a pointer)
    let name_w = wide(name);
    let mut table = [
        ServiceTableEntryW {
            name: name_w.as_ptr(),
            service_main: Some(service_main),
        },
        ServiceTableEntryW {
            name: ptr::null(),
            service_main: None,
        },
    ];
    let ok = unsafe { (fns.start_service_ctrl_dispatcher)(table.as_mut_ptr()) };
    if ok == 0 {
        Err(format!("StartServiceCtrlDispatcherW err={}", unsafe {
            GetLastError()
        }))
    } else {
        Ok(())
    }
}

/// SERVICE_MAIN: register the handler (must be first) → START_PENDING →
/// RUNNING → run the body → wait on the stop flag → STOPPED.
/// argv[0]=service name (for registration), argv[1..]=StartServiceW
/// arguments.
unsafe extern "system" fn service_main(argc: u32, argv: *mut *mut u16) {
    let fns = match advapi32() {
        Ok(f) => *f,
        Err(_) => return,
    };
    let utf16 = |p: *const u16| -> String {
        let mut len = 0usize;
        while *p.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
    };
    let svc_name = if !argv.is_null() && argc >= 1 && !(*argv).is_null() {
        utf16(*argv)
    } else {
        "rillane-svc".to_string()
    };
    let mut args = Vec::new();
    if !argv.is_null() {
        for i in 1..argc as isize {
            let p = *argv.offset(i);
            if p.is_null() {
                break;
            }
            args.push(utf16(p));
        }
    }

    let stop = STOP_FLAG
        .get()
        .cloned()
        .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
    let name_w = wide(&svc_name);
    let handle = (fns.register_service_ctrl_handler)(name_w.as_ptr(), handler_ex, ptr::null_mut());
    if handle.is_null() {
        return;
    }
    let mut st = ServiceStatus {
        service_type: SERVICE_WIN32_OWN_PROCESS,
        current_state: SERVICE_START_PENDING,
        controls_accepted: 0,
        win32_exit_code: NO_ERROR,
        service_specific_exit_code: 0,
        check_point: 0,
        wait_hint: 5000,
    };
    (fns.set_service_status)(handle, &mut st);
    st.current_state = SERVICE_RUNNING;
    st.controls_accepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    (fns.set_service_status)(handle, &mut st);

    // Body once (recovery / route installation), then idle until stop
    let body = RUN
        .get()
        .and_then(|r| r.lock().ok().and_then(|mut g| g.take()));
    let run = ServiceRun {
        stop: stop.clone(),
        args,
    };
    if let Some(b) = body {
        b(&run);
    }
    while !stop.load(Ordering::SeqCst) {
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    st.current_state = SERVICE_STOPPED;
    (fns.set_service_status)(handle, &mut st);
}

/// HandlerEx: STOP/SHUTDOWN → set the stop flag; everything else answers
/// NO_ERROR as usual.
unsafe extern "system" fn handler_ex(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            if let Some(s) = STOP_FLAG.get() {
                s.store(true, Ordering::SeqCst);
            }
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => NO_ERROR,
    }
}
