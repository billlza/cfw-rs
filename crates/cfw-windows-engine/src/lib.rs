//! Owned Windows data-plane child, below the application/privileged authority.
//!
//! A stopped child is not evidence of globally restored proxy/TUN state. This
//! layer admits local/SystemProxy data planes and separately journals current-
//! user WinINet settings. The installed backend requires independent Authority
//! cleanup before returning `NativeEngineStatus::Off`.

#[cfg(windows)]
pub mod backend;
#[cfg(windows)]
mod startup;
#[cfg(windows)]
pub mod update_package;
#[cfg(windows)]
pub use startup::{
    StartupError, WindowsStartupStatus, observe_windows_startup, set_windows_startup,
};

#[cfg(any(windows, test))]
pub mod authority;
#[cfg(any(windows, test))]
pub mod authority_journal;
#[cfg(any(windows, test))]
mod configuration;
#[cfg(any(windows, test))]
mod connection_binding;
#[cfg(any(windows, test))]
pub mod credential_lifecycle;
#[cfg(any(windows, test))]
mod protocol;
#[cfg(any(windows, test))]
mod proxy_endpoints;
#[cfg(any(windows, test))]
mod run_mode;
#[cfg(any(windows, test))]
pub use run_mode::RunMode;
#[cfg(any(windows, test))]
pub mod runtime_host;
#[cfg(any(windows, test))]
pub mod tunnel;
#[cfg(any(windows, test))]
pub mod user_agent;
#[cfg(any(windows, test))]
pub use configuration::{
    CheckedProbeConfiguration, CheckedStartConfiguration, PreparedConfig, ResolvedProbe,
    ResolvedProjection,
};

#[cfg(windows)]
mod known_folder;
#[cfg(windows)]
mod lineage;
#[cfg(windows)]
mod peer;
#[cfg(all(windows, feature = "native-service-validation"))]
pub use peer::recorded_logon_ended_for_validation;
#[cfg(windows)]
pub use peer::{
    LiveConsoleSession, NativePeerIdentity, NativePeerProcess, NativeUserSession,
    PeerIdentityError, ServiceAuthorizationError, ServicePeerAuthorization,
    UserAgentLeaseRequirement, authorize_service_request,
};
#[cfg(windows)]
mod service_peer;
#[cfg(windows)]
pub use service_peer::{
    LocalServicePipe, PacketAuthority, ServiceClientRole, ServicePeerError, WindowsServicePeer,
    configure_service_process_observation,
};
#[cfg(windows)]
mod service_transport;
#[cfg(windows)]
pub use service_transport::{
    AuthenticatedServiceRequest, LocalServiceConnection, LocalServiceListener, ServiceChannel,
    ServicePayload, ServiceTransportError,
};
#[cfg(windows)]
mod listeners;
#[cfg(all(
    windows,
    any(
        feature = "native-engine-validation",
        feature = "native-service-validation"
    )
))]
pub mod native_http_validation;
#[cfg(all(windows, feature = "native-service-validation"))]
pub mod native_wintun_validation;
#[cfg(windows)]
pub use lineage::{LineageError, WindowsEngineGenerationStore};
#[cfg(all(windows, feature = "native-service-validation"))]
pub use listeners::observe_tcp_listeners_at_port;
#[cfg(windows)]
mod process;
#[cfg(windows)]
mod process_handles;
#[cfg(all(windows, feature = "native-service-validation"))]
pub use process_handles::ProcessHandleList;
#[cfg(windows)]
mod system_proxy;
#[cfg(windows)]
pub use process::{
    CheckedConfiguration, EngineProcess, RunningChild, StoppedChild, VerifiedExecutable,
};
#[cfg(windows)]
pub use system_proxy::{
    LanProxyObservation, ProxyError, ProxyOwnershipObservation, ProxyRestorationObservation,
    ProxySettings, ProxySettingsReceipt, ProxySettingsRestored, WindowsSystemProxy,
    observe_lan_proxy_ports, observe_lan_proxy_state,
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Windows engine configuration: {0}")]
    Configuration(&'static str),
    #[error("Windows engine control protocol: {0}")]
    Protocol(&'static str),
    #[error("Windows engine rejected operation: {0}")]
    Rejected(&'static str),
    #[error("Windows engine I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("Windows engine {operation}: {source}")]
    Operation {
        operation: &'static str,
        #[source]
        source: std::io::Error,
    },
    #[cfg(windows)]
    #[error("Windows engine private runtime directory: {0}")]
    Storage(#[from] cfw_windows_storage::Error),
    #[cfg(windows)]
    #[error("Windows engine cannot stop before proxy restoration: {0}")]
    ProxyRestoration(Box<ProxyError>),
    #[error("Windows engine operation exceeded its deadline")]
    Timeout,
    #[error("Windows engine operation was cancelled before completion")]
    Cancelled,
    #[error("Windows engine process exited unexpectedly")]
    Exited,
    #[error("Windows engine emergency cleanup could not be verified")]
    Cleanup,
    #[error(
        "Windows inspection Job retirement population is incomplete: observed={observed}, total={total}, active={active}"
    )]
    JobRetirementIncomplete {
        observed: u32,
        total: u32,
        active: u32,
    },
    #[error("Windows engine operation failed ({operation}); cleanup also failed ({cleanup})")]
    CleanupFailed {
        operation: Box<Error>,
        cleanup: Box<Error>,
    },
    #[error("Windows engine executable does not match the installation identity")]
    ExecutableIdentity,
}
