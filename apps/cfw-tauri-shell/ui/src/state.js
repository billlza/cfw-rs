import pageDefinitions from "./pages.json" with { type: "json" };
import { IDLE_UPDATE_INSTALL } from "./update-install.js";
import { trackPageVisits } from "./page-visits.js";

// Dashboard pages. 0.3.5 received this list from `boot_payload`; the 0.4.0
// payload carries product identity only, so the renderer imports the shared
// source-owned page contract instead of inventing pages from a stale field.
export const PAGES = pageDefinitions;

/// Preference defaults, matching `UiPreferences::default()`. They are replaced
/// by the real snapshot during bootstrap; nothing else is ever assumed.
export const defaultSettings = {
  theme: "system",
  font_family: "",
  language: "system",
  retain_window_bounds: true,
  launch_at_login: false,
  silent_start: false,
  check_for_updates: false,
};

export const defaultSettingsSnapshot = {
  persisted: false,
  resolved_locale: "en",
  settings: { ...defaultSettings },
  launch_at_login: {
    persisted_intent: false,
    live_status: "unknown",
    matches_persisted_intent: false,
  },
};

export const THEME_OPTIONS = [
  { value: "system", label: "System" },
  { value: "light", label: "Light" },
  { value: "dark", label: "Dark" },
];

export const defaultEngineStatus = {
  desiredMode: "off",
  state: "Off",
  mode: "off",
  active: false,
  systemProxyActive: false,
  tunnelActive: false,
  systemProxyAvailable: false,
  localProxyAvailable: false,
  tunnelAvailable: false,
  tunnelSystemProxyAvailable: false,
  providerManagementAvailable: false,
  availabilityReason: null,
  observationRecheckPending: false,
  startupRecoveryAvailable: false,
  serviceApproval: null,
  cutoverReady: false,
  cutoverReason: null,
  generation: 0,
  configDigest: null,
  runtimeIdentity: null,
};

export const state = {
  payload: { product: { name: "Clash", version: null } },
  settingsSnapshot: defaultSettingsSnapshot,
  settingsUnavailableReason: null,
  appearanceSaving: false,
  // The saved settings files that the host cannot read, and why, or why that
  // could not be checked.
  unreadableSettings: { files: [], error: null },
  launchAtLogin: {
    persistedIntent: false,
    liveStatus: "unknown",
    matchesPersistedIntent: false,
  },
  platform: null,
  // Engine status envelope (`engine_snapshot`), validated against its runtime
  // identity before it is allowed to claim an active data plane.
  engine: { ...defaultEngineStatus },
  // Renderer-side feedback only. Rust admission remains the correctness
  // boundary for duplicate shortcuts, direct IPC, and multiple webviews.
  engineMutationBusy: false,
  identityRecoveryRestartRequired: false,
  identityRecoveryError: null,
  // The last refused mode request may leave the coordinator Off. Keep its
  // bounded diagnostic visible until the next explicit mode request.
  engineMutationError: null,
  // Whether this process is the controlled `--migration-handoff` instance,
  // read from `boot_payload`. Optional maintenance offers the restart that
  // enters the handoff; only that instance drives destructive legacy work.
  migrationHandoff: false,
  // Optional legacy CFM maintenance is entered from Settings. Unfinished
  // operations remain visible independently of this presentation preference.
  legacyMaintenanceOpen: false,
  // Application-owned parent launch status, queried through `boot_payload` so
  // renderer reload cannot lose an in-flight or failed handoff.
  migrationHandoffStatus: { state: "idle" },
  // Latest validated `legacy_retirement_status` (`{ state, ... }`). An IPC or
  // schema failure becomes the explicit local `unverifiable` state; it is
  // never represented as an ordinary absence or a cleared migration.
  retirement: null,
  // In-flight cutover progress within the handoff instance.
  cutover: {
    busy: false,
    target: "system_proxy",
    awaitingApproval: false,
    message: null,
    receiptId: null,
    receiptTarget: null,
    receiptIssuedAt: null,
    receiptExpiresAt: null,
    confirmedReceiptId: null,
    dnsReviewedReceiptId: null,
  },
  // Values read out of the projected engine configuration. Null means the
  // projection could not be read, never a placeholder port or endpoint.
  projection: { mixedPort: null, controller: null, logLevel: null, error: null },
  networkDiagnostics: null,
  mode: "Rule",
  logLevel: null,
  runtimeSettings: null,
  runtimeSettingsError: null,
  runtimeSettingsDialog: null,
  proxyFilter: "",
  activeProxyGroup: null,
  collapsedProxyGroups: new Set(),
  logFilter: "all",
  logSearch: "",
  logsPaused: false,
  connectionSearch: "",
  connectionPanel: "live",
  ruleSearch: "",
  connectionSort: "age",
  connectionSortDesc: false,
  connectionPaused: false,
  connectionDetailId: null,
  closingConnectionIds: new Set(),
  closingAllConnections: false,
  lastRefresh: "Just now",
  controllerStatus: "controller offline",
  proxyGroupHideTimeouts: new Map(),
  proxyDelayResults: new Map(),
  proxyDelayMessage: null,
  proxyDelayGroup: null,
  toggles: {
    systemProxy: false,
    tunMode: false,
    // Projection-bound switches. They can only be off in this build and are
    // rendered disabled with the backend's own reason.
    allowLan: false,
    mixin: false,
    startAtLogin: false,
    silentStart: false,
    checkForUpdates: false,
    retainWindowBounds: true,
    // Session-only view options. They are not persisted because the 0.4.0
    // preference store has no field for them.
    breakOnProxyChange: true,
    testingDelays: false,
    hideUnavailable: false,
    showProxyFilter: true,
    showProxiesList: true,
    showProcess: true,
  },
  proxyBlinkNode: null,
  traffic: {
    upload: 0,
    download: 0,
    runtimeSeconds: 0,
  },
  // Wall-clock millis when the engine was first observed active; null when it is
  // not. Drives a real uptime instead of an always-incrementing counter.
  engineStartedAt: null,
  // Live GeoIP status from app home. 0.4.0 consumes no GeoIP database, so this
  // only reports a leftover legacy file.
  geoipStatus: null,
  controllerVersion: null,
  connectionStreamRevision: 0,
  connectionStream: {
    at: 0,
    uploadTotal: 0,
    downloadTotal: 0,
    rows: new Map(),
  },
  profiles: [],
  // Stored profiles that fail current validation. They are listed with the
  // validator message so they can be deleted, and are never selectable,
  // startable or counted as the active profile.
  invalidProfiles: [],
  // A failed repository snapshot is distinct from a successfully read empty
  // repository. Migration and projection may only interpret the latter as
  // "no selected profile".
  profilesUnavailableReason: null,
  // Subscriptions refreshed in the background: the stored interval, what the
  // last attempt left beside a profile (by profile id), why the host's state
  // could not be read, and the profiles whose waiting change is being applied.
  subscriptionUpdates: { interval: "off", notes: new Map(), error: null, applying: new Set() },
  legacyProfileMigrationPreview: null,
  // The profile open in the inspector, as it was read: `focusKey` names the
  // section its editor goes to as it is first drawn, and `draft` is what is
  // typed in that editor until it is saved.
  profileInspector: null,
  profileFileImporting: false,
  /** @type {{ id: string, x: number, y: number } | null} */
  profileContextMenu: null,
  updateInfo: null,
  /** Renderer view of an in-app installation; the host owns the installation. */
  updateInstall: { ...IDLE_UPDATE_INSTALL },
  /** @type {{ kind: string, id?: string, payload?: any } | null} */
  glassDialog: null,
  /** Credential setup for one profile; secrets never enter this object. */
  credentialSetup: null,
  credentialGcPreview: null,
  proxyGroups: [],
  savedProfilePolicy: null,
  savedProfilePolicyError: null,
  savedProxySelectionBusy: false,
  logs: [],
  connections: [],
  providers: [],
  ruleProviders: [],
  providerCapabilityError: null,
  rules: [],
  providerActions: new Set(),
  providerBulkActions: new Set(),
};
// The app opens on General. `trackPageVisits` keeps the page shown and
// counts its visits.
trackPageVisits(state, "general");

export const navInitials = {
  general: "G",
  proxies: "P",
  profiles: "F",
  providers: "V",
  logs: "L",
  connections: "C",
  rules: "R",
  settings: "S",
  feedback: "?",
};

export const primaryNavIds = new Set(PAGES.map((page) => page.id));
// Maximum visible rows and retained rows per level (four normalized levels).
export const MAX_LOG_ROWS = 200;
export const MAX_CONNECTION_ROWS = 500;
export const runtime = {
  // A fresh installation restarts the background services while the dashboard
  // makes its first status read. The host then offers the explicit recovery;
  // the dashboard asks for it by itself at these delays before it asks the
  // user. `attempts` counts the automatic requests of this process.
  startupRecovery: { delays: [4000, 12000], attempts: 0, timer: null, exhausted: false },
  savedProfilePolicyEpoch: 0,
  renderFrame: null,
  connectionsPatchFrame: null,
  logStreamFrame: null,
  globalEventsBound: false,
  connectionRowEls: null,
  delayTestGeneration: 0,
  // Monotonically changes whenever the verified engine runtime identity
  // changes. Controller-backed async work captures this value together with
  // the native generation/config digest and may publish only while all three
  // still match.
  engineIdentityEpoch: 0,
  engineStatusRequestId: 0,
  // Proxy mode and selector writes share one native-controller lane. The
  // per-resource epoch coalesces rapid duplicate intent, while the single
  // queue preserves native write order across mode and selector mutations.
  controllerMutationEpoch: 0,
  controllerMutationRunning: false,
  controllerMutationQueue: [],
  controllerMutationLatestByLane: new Map(),
  controllerMutationPendingByLane: new Map(),
  connectionsLiveStream: {
    binding: null,
    intentEpoch: 0,
    desiredRunning: false,
    operation: Promise.resolve(),
  },
  logLiveStream: {
    binding: null,
    intentEpoch: 0,
    desiredRunning: false,
    operation: Promise.resolve(),
  },
};

export function pageById(id) {
  const page = PAGES.find((candidate) => candidate.id === id);
  if (!page) throw new TypeError(`unknown renderer page id: ${String(id)}`);
  return page;
}

/// The selected valid profile. Another listed profile never stands in for it.
export function activeProfile() {
  return state.profiles.find((profile) => profile.active)
    ?? { id: "none", name: "No Profile", updated: "never", traffic: "0 B", active: false };
}
