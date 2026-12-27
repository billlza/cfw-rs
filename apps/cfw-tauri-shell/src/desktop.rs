//! One native process, one coordinator. The GUI owns its main loop. The two
//! callbacks are valid until process exit and never retain Rust buffers.
use super::*;
use serde::Serialize;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex, OnceLock};
use tokio::runtime::Runtime;

type Notify = extern "C" fn(*const u8, usize) -> bool;
type Schedule = extern "C" fn(extern "C" fn(usize), usize) -> bool;
type Task = Box<dyn FnOnce() + Send>;

// A copied installer runs without any of the GUI's adjacent libraries.
// Hand the admitted dashboard (and any single-use migration lease) to the
// UI thread exactly once. Tool modes terminate in launch_context.
static LAUNCH: Mutex<Option<LaunchContext>> = Mutex::new(None);

#[unsafe(no_mangle)]
pub extern "C" fn cfw_prepare_launch() {
    let mut pending = LAUNCH.lock().expect("launch state");
    if pending.is_some() || RUNTIME.get().is_some() {
        eprintln!("duplicate desktop launch admission");
        std::process::exit(STARTUP_ADMISSION_EXIT_CODE);
    }
    *pending = Some(launch_context());
}

static RUNTIME: OnceLock<Runtime> = OnceLock::new();
static HOST: OnceLock<AppHandle> = OnceLock::new();
pub(crate) fn runtime() -> &'static Runtime {
    RUNTIME
        .get()
        .expect("native runtime installed before application launch")
}

pub(crate) type State<'a, T> = &'a T;
#[derive(Clone)]
pub(crate) struct AppHandle(Arc<Services>);
#[derive(Clone)]
pub(crate) struct MainWindow(AppHandle);
impl MainWindow {
    pub(crate) fn app_handle(&self) -> &AppHandle {
        &self.0
    }
    pub(crate) fn label(&self) -> &'static str {
        "main"
    }
    pub(crate) fn hide(&self) -> Result<(), String> {
        self.0.emit("window", "hide")
    }
}

pub(crate) trait Service: Sized {
    fn slot(app: &AppHandle) -> &OnceLock<Self>;
}
macro_rules! services {
    ($($field:ident : $ty:ty),* $(,)?) => {
        struct Services {
            notify: Notify, schedule: Schedule,
            permits: tokio::sync::Semaphore,
            $( $field: OnceLock<$ty>, )*
        }
        impl Services {
            fn new(notify:Notify,schedule:Schedule)->Self {
                Self{notify,schedule, permits:tokio::sync::Semaphore::new(32), $($field:OnceLock::new(),)*}
            }
        }
        $(impl Service for $ty {
            fn slot(app:&AppHandle) -> &OnceLock<Self> { &app.0.$field }
        })*
    }
}
services! {
    diagnostics: Diagnostics, language:i18n::NativeLanguage, startup:startup_state::NativeStartup,
    instance: desktop_instance::Instance,
    launch: LaunchContext, maintenance:PlatformMaintenanceGate, lifecycle:AppLifecycle,
    streams:LiveStreams, providers:commands::ManagedProviders,
    subscriptions:commands::SubscriptionUpdates, network:commands::NetworkDiagnosticsGate,
    checks:connection_diagnostics::DiagnosticsGate, tray:TrayMenuState,
    automation:automation::ManagedAutomation, bounds:WindowBoundsManager,
    settings:commands::UiSettingsMutations, updater:UpdaterSecurityState,
    engine:engine::ManagedEngine, profiles:commands::ManagedProfiles, watch:tunnel_approval::ApprovalWatch,
    geometry:Mutex<window_state::Geometry>,
}
impl AppHandle {
    pub(crate) fn state<T: Service>(&self) -> &T {
        T::slot(self)
            .get()
            .expect("registered service required after startup admission")
    }
    pub(crate) fn manage<T: Service>(&self, service: T) -> bool {
        T::slot(self).set(service).is_ok()
    }
    pub(crate) fn main_window(&self) -> MainWindow {
        MainWindow(self.clone())
    }
    pub(crate) fn emit(&self, name: &str, payload: impl Serialize) -> Result<(), String> {
        #[derive(Serialize)]
        struct Event<'a, T> {
            event: &'a str,
            data: T,
        }
        self.send(Event {
            event: name,
            data: payload,
        })
    }
    fn send(&self, payload: impl Serialize) -> Result<(), String> {
        let bytes =
            zeroize::Zeroizing::new(serde_json::to_vec(&payload).map_err(|e| e.to_string())?);
        if !(self.0.notify)(bytes.as_ptr(), bytes.len()) {
            return Err("native delivery rejected".into());
        }
        Ok(())
    }
    pub(crate) fn run_on_main_thread(
        &self,
        task: impl FnOnce() + Send + 'static,
    ) -> Result<(), String> {
        extern "C" fn run(address: usize) {
            // SAFETY: schedule transfers this single Box to the main loop exactly once.
            let task = unsafe { Box::from_raw(address as *mut Task) };
            let _guard = runtime().enter();
            task();
        }
        let ptr = Box::into_raw(Box::new(Box::new(task) as Task));
        if !(self.0.schedule)(run, ptr as usize) {
            // SAFETY: a rejected task was never submitted.
            unsafe { drop(Box::from_raw(ptr)) };
            return Err("native main loop is shutting down".into());
        }
        Ok(())
    }
    pub(crate) fn exit(&self, status: i32) {
        if let Err(error) = self.state::<Diagnostics>().flush() {
            eprintln!("final diagnostic flush failed: {error}")
        }
        if let Err(error) = self.emit("exit", status) {
            eprintln!("exit failed: {error}");
            std::process::exit(status)
        }
    }
    pub(crate) fn restart(&self) -> ! {
        // A replacement macOS process must not race the previous dashboard's
        // lock. exec closes the non-inheritable instance lease before startup.
        #[cfg(target_os = "macos")]
        {
            use std::os::unix::process::CommandExt;
            let error = match std::env::current_exe() {
                Ok(exe) => std::process::Command::new(exe).exec(),
                Err(error) => error,
            };
            eprintln!("restart failed: {error}");
            std::process::exit(1)
        }
        #[cfg(windows)]
        match std::env::current_exe().and_then(|exe| std::process::Command::new(exe).spawn()) {
            Ok(_) => std::process::exit(0),
            Err(error) => {
                eprintln!("restart failed: {error}");
                std::process::exit(1)
            }
        }
    }
}

#[repr(u8)]
pub enum StartResult {
    Failed = 0,
    Primary = 1,
    Existing = 2,
}

/// Order the GUI calls once, from the platform UI thread. Rust owns all
/// initialized state for the lifetime of this single-instance application.
#[unsafe(no_mangle)]
pub extern "C" fn cfw_start(notify: Notify, schedule: Schedule) -> StartResult {
    let Some(launch) = LAUNCH.lock().expect("launch state").take() else {
        eprintln!("missing desktop launch admission");
        return StartResult::Failed;
    };
    let rt = match Runtime::new() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("runtime initialization failed: {e}");
            return StartResult::Failed;
        }
    };
    if RUNTIME.set(rt).is_err() {
        return StartResult::Failed;
    }
    let _guard = runtime().enter();
    let app = AppHandle(Arc::new(Services::new(notify, schedule)));
    macro_rules! register {($($expr:expr),+ $(,)?)=>{$(if !app.manage($expr){return StartResult::Failed})+}}
    let instance = if launch.is_migration_handoff() {
        desktop_instance::Instance::Handoff
    } else {
        match settings_store().and_then(|store| desktop_instance::acquire(&store.paths().app_home))
        {
            Ok(desktop_instance::Instance::Existing) => return StartResult::Existing,
            Ok(instance) => instance,
            Err(error) => {
                eprintln!("desktop admission failed: {error}");
                return StartResult::Failed;
            }
        }
    };
    register!(
        instance,
        launch,
        Diagnostics::start(),
        i18n::NativeLanguage::default(),
        startup_state::NativeStartup::default(),
        PlatformMaintenanceGate::default(),
        AppLifecycle::default(),
        LiveStreams::default(),
        commands::ManagedProviders::default(),
        commands::SubscriptionUpdates::default(),
        commands::NetworkDiagnosticsGate::default(),
        connection_diagnostics::DiagnosticsGate::default(),
        TrayMenuState::default(),
        automation::ManagedAutomation::default(),
        WindowBoundsManager::default(),
        commands::UiSettingsMutations::default(),
        UpdaterSecurityState::default(),
        Mutex::new(window_state::Geometry::default())
    );
    if HOST.set(app.clone()).is_err() {
        return StartResult::Failed;
    }
    startup::start(app);
    StartResult::Primary
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    command: String,
    args: serde_json::Map<String, Value>,
}

/// # Safety
/// The input is a readable, immutable UTF-8 slice for this call. The caller
/// must use a distinct positive id until it receives a terminal response.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfw_call(id: u64, bytes: *const u8, len: usize) -> bool {
    let Some(app) = HOST.get() else { return false };
    if bytes.is_null() || len == 0 || len > 32 * 1024 * 1024 || id == 0 {
        return false;
    }
    let Ok(permit) = app.0.permits.try_acquire() else {
        return false;
    };
    // SAFETY: copied before the caller releases its buffer.
    let owned =
        zeroize::Zeroizing::new(unsafe { std::slice::from_raw_parts(bytes, len) }.to_owned());
    runtime().spawn(async move {
        let job = tokio::spawn(async move {
            let request: Request =
                serde_json::from_slice(&owned).map_err(|_| "invalid native request".to_string())?;
            drop(owned);
            router::invoke(app, &request.command, request.args).await
        });
        let reply = match job.await {
            Ok(Ok(data)) => json!({"id":id,"data":data}),
            Ok(Err(error)) => json!({"id":id,"error":error}),
            Err(error) => json!({"id":id,"error":format!("native task failed: {error}")}),
        };
        drop(permit);
        if let Err(e) = app.send(reply) {
            eprintln!("response {id} failed: {e}")
        }
    });
    true
}

#[cfg(all(test, cfw_native_route_validation))]
pub(crate) fn route_test_handle() -> AppHandle {
    extern "C" fn receive(_: *const u8, _: usize) -> bool {
        // The test client consumes command results directly. No window owns
        // the unsolicited connection snapshots.
        true
    }
    extern "C" fn no_ui(_: extern "C" fn(usize), _: usize) -> bool {
        false
    }
    let app = AppHandle(Arc::new(Services::new(receive, no_ui)));
    let startup = startup_state::NativeStartup::default();
    startup.install(|| Ok(())).unwrap();
    startup.finish(Ok(())).unwrap();
    assert!(app.manage(startup));
    assert!(app.manage(LaunchContext::dashboard()));
    assert!(app.manage(LiveStreams::default()));
    app
}

#[tokio::test]
async fn hidden_checks_the_empty_argument_contract_before_window_state() {
    extern "C" fn notify(_: *const u8, _: usize) -> bool {
        false
    }
    extern "C" fn schedule(_: extern "C" fn(usize), _: usize) -> bool {
        false
    }
    let app = AppHandle(Arc::new(Services::new(notify, schedule)));
    let mut extra = serde_json::Map::new();
    extra.insert("unexpected".into(), Value::Null);
    // No LaunchContext yet. Even accessing it before rejecting the input fails.
    assert_eq!(
        router::invoke(&app, "hidden", extra).await.unwrap_err(),
        "unknown command parameter"
    );
    assert!(app.manage(LaunchContext::dashboard()));
    assert_eq!(
        router::invoke(&app, "hidden", serde_json::Map::new())
            .await
            .unwrap(),
        Value::Null
    );
}
