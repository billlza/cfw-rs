import { t } from "./i18n.js";
import { platformPresentation } from "./platform-presentation.js";
import { networkSettingsKnown, networkSettingsReason } from "./runtime-settings.js";
import { renderUnreadableSettingsNotice } from "./unreadable-settings.js";
// General page rendering has no native side effects. Runtime controls use the
// same transaction commands as the settings page.
export function createGeneralView({ state, escapeHtml, engineStateLabel, engineToggleCapability, launchAtLoginPresentation, modeHasTunnel, modeHasSystemProxy, renderMigrationBanner, renderRowReason, renderStartupRecoveryNotice, renderObservationRecheckNotice, renderCatLogo, generalIconButton, renderRowNote, renderInlineSwitch, tunnelValueLabel, systemProxyValueLabel, REASONS, RUNTIME_LOG_LEVELS }) {
  return function renderGeneral() {
  const product = state.payload.product;
  const presentation = platformPresentation(product.operating_system);
  const appVersion = product.version ?? "—";
  const update = state.updateInfo;
  const updateBadge = update?.available && update?.version
    ? `<button type="button" class="cfw-update-badge" data-action="check-for-updates" title="${escapeHtml(t("Update available — click to download"))}">→ v${escapeHtml(String(update.version))}</button>`
    : "";
  const engine = state.engine;
  const projection = state.projection;
  const settingsView = state.runtimeSettings;
  const settingsReason = networkSettingsReason(state);
  const settingsKnown = networkSettingsKnown(state);
  const statusDot = engine.active ? "cfw-status-dot on" : "cfw-status-dot";
  const localPort = projection.mixedPort ?? settingsView?.effective.mixed_port;
  const listenAddress = localPort ? `127.0.0.1:${localPort}` : null;
  // What a row says beside a switch of the runtime settings follows the
  // switch, which is drawn off while its setting is not known.
  const knownSettings = settingsKnown ? settingsView : null;
  // Whether the engine chose its port or keeps one is known from the saved
  // settings, which say it of the engine only while they are known and in
  // force. The row names no policy otherwise, and its button says why it is
  // held where the note would have.
  const portPolicy = !knownSettings?.in_force ? null
    : knownSettings.settings.preferred_mixed_port === null ? t("Automatic port") : t("Configured port");
  const lan = knownSettings?.effective.lan_proxy ?? null;
  const bind = !knownSettings ? t("unavailable") : lan ? `${lan.listen}:${lan.port}` : t("Off");
  const logLevel = settingsView?.effective.log_level ?? projection.logLevel ?? state.logLevel ?? "info";
  // The running engine names itself in its version string ("sing-box 1.14.4").
  const engineLabel = engine.serviceApproval ? `sing-box · ${t("Needs approval")}`
    : state.controllerVersion?.version ?? `sing-box · ${engineStateLabel(engine)}`;
  const tunnelCapability = engineToggleCapability("tunMode");
  const proxyCapability = engineToggleCapability("systemProxy");
  const tunnelReason = tunnelCapability.available ? null : tunnelCapability.reason;
  const proxyReason = proxyCapability.available ? null : proxyCapability.reason;
  const tunnelRetryDisabled = state.engineMutationBusy || !tunnelCapability.available ? " disabled" : "";
  const proxyRetryDisabled = state.engineMutationBusy || !proxyCapability.available ? " disabled" : "";
  const launchAtLogin = launchAtLoginPresentation();
  // The selected profile's country rules are unknown while its saved policy
  // is loading (cleared, without an error) or failed to load, and runtime
  // settings are unknown until read and after a failed reload, which keeps
  // the previous snapshot beside the error. Unknown values are shown as such,
  // never as "no rules" or as a stale switch.
  const countriesKnown = state.savedProfilePolicyError == null
    && (state.savedProfilePolicy != null || !state.profiles.some((profile) => profile.active));
  const countries = countriesKnown ? state.savedProfilePolicy?.geoipCountries.join(", ") ?? "" : "";
  const mainlandChinaDirect = knownSettings?.effective.mainland_china_direct;
  const countryRules = mainlandChinaDirect === true
    ? (countries ? t("Mainland China direct · {countries}", { countries }) : t("Mainland China direct"))
    : countries || (mainlandChinaDirect === false && countriesKnown ? t("No country rules configured") : t("unavailable"));
  const tunnelRecoveryAction = engine.state === "AwaitingApproval"
    ? `<button class="cfw-text-button" data-action="retry-tun-mode"${tunnelRetryDisabled}>${escapeHtml(t("Approve…"))}</button>`
    : engine.state === "Failed" && modeHasTunnel(engine.desiredMode)
      ? `<button class="cfw-text-button" data-action="retry-tun-mode"${tunnelRetryDisabled}>${escapeHtml(t("Retry"))}</button>`
      : "";
  // Only the macOS System Extension install reports AwaitingApproval. The shell
  // waits for macOS to answer the request and repeats the start once the
  // extension is allowed; Approve… repeats it at once, for example after that
  // bounded wait has ended.
  const tunnelApprovalNote = engine.state === "AwaitingApproval"
    ? renderRowNote(t("Continues once allowed"), t("Allow the extension under System Settings › General › Login Items & Extensions and the start continues by itself. If it does not, click Approve… again."))
    : "";
  const proxyRecoveryAction = engine.state === "Failed" && modeHasSystemProxy(engine.desiredMode)
    ? `<button class="cfw-text-button" data-action="retry-system-proxy"${proxyRetryDisabled}>${escapeHtml(t("Retry"))}</button>`
    : "";
  const cancellationDisabled = state.engineMutationBusy || state.migrationHandoff ? " disabled" : "";
  const tunnelCancellationAction = modeHasTunnel(engine.desiredMode) && !engine.tunnelActive
    ? `<button class="cfw-text-button" data-action="cancel-tun-mode"${cancellationDisabled}>${escapeHtml(t("Cancel request"))}</button>`
    : "";
  const proxyCancellationAction = modeHasSystemProxy(engine.desiredMode) && !engine.systemProxyActive
    ? `<button class="cfw-text-button" data-action="cancel-system-proxy"${cancellationDisabled}>${escapeHtml(t("Cancel request"))}</button>`
    : "";
  const migrationBanner = renderMigrationBanner();
  const engineReason = state.engineMutationError ?? engine.availabilityReason;
  return `
    <div class="cfw-general-view${state.payload?.native_ui?.general_switches === true && !state.migrationHandoff ? " native-general-switches" : ""}">
      <section class="cfw-header">
        <div class="cfw-app-mark">${renderCatLogo()}</div>
        <div class="cfw-title">
          <span>${escapeHtml(product.name)}</span>
          <small>v${escapeHtml(appVersion)}${updateBadge}</small>
        </div>
        <span class="cfw-slogan" aria-hidden="true">Less Network<br>More Freedom</span>
      </section>

      <section class="cfw-content${migrationBanner ? " cfw-content-migration" : ""}">
        ${migrationBanner}
        ${renderUnreadableSettingsNotice()}
        ${engine.startupRecoveryAvailable && !state.migrationHandoff
          ? renderStartupRecoveryNotice(engineReason, engine.serviceApproval, product.operating_system)
          : engine.observationRecheckPending && !state.engineMutationError
            ? renderObservationRecheckNotice(engineReason)
            : engineReason ? renderRowReason(engineReason) : ""}
        ${state.nativeGeneralPresentationError ? renderRowReason(state.nativeGeneralPresentationError) : ""}
        <div class="cfw-row">
          <div class="cfw-row-left">
            <span>${escapeHtml(t("Port"))}</span>
            <span class="general-icons">
              ${generalIconButton("copy-proxy-exports", "terminal", t(presentation.copyProxyCommands))}
            </span>
          </div>
          <div class="cfw-row-right">
            <button type="button" class="cfw-text-button" data-action="open-runtime-settings"${settingsReason || state.engineMutationBusy ? " disabled" : ""}${settingsReason && !portPolicy ? ` title="${escapeHtml(settingsReason)}"` : ""}>${escapeHtml(listenAddress ?? t("unavailable"))}</button>
            ${portPolicy ? renderRowNote(portPolicy, settingsReason ?? t("Click to change the local proxy port, log level, MTU or LAN sharing.")) : ""}

          </div>
        </div>

        <div class="cfw-row">
          <div class="cfw-row-left">
            <span>${escapeHtml(t("Allow LAN"))}</span>
            <span class="general-icons">
              ${generalIconButton("allow-lan-info", "info", REASONS.allowLan)}
              ${generalIconButton("show-network-interfaces", "device-hub", t("Network interfaces"))}
            </span>
          </div>
          <div class="cfw-row-right">
            <span class="cfw-link-value" title="${escapeHtml(REASONS.bindAddress)}">${escapeHtml(t("Bind: {address}", { address: bind }))}</span>
            ${knownSettings ? renderRowNote(lan ? t("Trusted sources only") : t("Local devices only"), settingsReason ?? REASONS.allowLan) : ""}
            ${renderInlineSwitch("allowLan", t("Allow LAN"), { reason: settingsReason, valueKnown: settingsKnown, disabled: state.engineMutationBusy })}
          </div>
        </div>

        <div class="cfw-row">
          <div class="cfw-row-left">${escapeHtml(t("Log Level"))}</div>
          <div class="cfw-row-right">
            <select class="cfw-select" data-runtime-log-level aria-label="${escapeHtml(t("Engine log level"))}"${settingsReason || state.engineMutationBusy ? " disabled" : ""}>
              ${RUNTIME_LOG_LEVELS.map((level) => `<option value="${level}"${level === logLevel ? " selected" : ""}>${level}</option>`).join("")}
            </select>
            ${renderRowNote(t("Applied and saved"), settingsReason ?? REASONS.logLevel)}
          </div>
        </div>

        <div class="cfw-row">
          <div class="cfw-row-left">IPv6 DNS</div>
          <div class="cfw-row-right">
            <span class="cfw-link-value">${knownSettings?.effective.ipv6_dns_enabled === true ? t("On") : knownSettings?.effective.ipv6_dns_enabled === false ? t("Off") : t("unavailable")}</span>
            ${renderInlineSwitch("ipv6DNS", "IPv6 DNS", { reason: settingsReason, valueKnown: settingsKnown, disabled: state.engineMutationBusy, title: t("Enable IPv6 address resolution. Changes are applied and saved; existing connections may reconnect.") })}
          </div>
        </div>

        <div class="cfw-row">
          <div class="cfw-row-left">
            <span>${escapeHtml(t("Engine"))}</span>
            <span class="general-icons">
              ${generalIconButton("preview-runtime-config", "memory", t("Preview the projected configuration this engine runs"))}
              ${generalIconButton("dns-query", "dns", t("Resolve a host through the running engine"))}
            </span>
          </div>
          <div class="cfw-row-right">
            <span class="cfw-link-value core-version-link" title="${escapeHtml(projection.controller ? t("app-owned controller {controller}", { controller: projection.controller }) : "the controller exists only while an engine is running")}">
              <i class="${statusDot}"></i>
              <span>${escapeHtml(engineLabel)}</span>
            </span>
            ${engine.startupRecoveryAvailable && !state.migrationHandoff
              ? `<button class="cfw-text-button" data-action="reconcile-startup-services" title="${escapeHtml(t("Check and restore background services while keeping the engine stopped."))}"${state.engineMutationBusy ? " disabled" : ""}>${escapeHtml(t(state.engineMutationBusy ? "Recovering…" : "Recover background services"))}</button>`
              : `<button class="cfw-text-button" data-action="toggle-core" ${state.engineMutationBusy || state.migrationHandoff ? "disabled" : ""}>${engine.desiredMode === "off" ? t("Start core") : t("Stop core")}</button>`}
          </div>
        </div>

        <div class="cfw-row">
          <div class="cfw-row-left">TUN MTU</div>
          <div class="cfw-row-right"><button type="button" class="cfw-text-button" data-action="open-runtime-settings"${settingsReason || state.engineMutationBusy ? " disabled" : ""}${settingsReason ? ` title="${escapeHtml(settingsReason)}"` : ""}>${escapeHtml(String(settingsView?.effective.tunnel_mtu ?? t("unavailable")))}</button></div>
        </div>

        <div class="cfw-row">
          <div class="cfw-row-left">${escapeHtml(t("Home Directory"))}</div>
          <div class="cfw-row-right">
            <button class="cfw-text-button" data-action="open-home-directory">${escapeHtml(t("Open Folder"))}</button>
          </div>
        </div>

        <div class="cfw-row">
          <div class="cfw-row-left">${escapeHtml(t("GeoIP Database"))}</div>
          <div class="cfw-row-right">
            <span class="cfw-link-value">${escapeHtml(countryRules)}</span>
            ${renderRowNote(t("Automatic updates"), mainlandChinaDirect === true ? REASONS.mainlandChinaDirect : REASONS.geoip)}
          </div>
        </div>

        <div class="cfw-row">
          <div class="cfw-row-left">
            <span>${escapeHtml(t("TUN Mode"))}</span>
            <span class="general-icons">
              ${generalIconButton("tun-info", "info", t(presentation.tunnelInfoHint))}
              ${generalIconButton("tun-restore-dns-info", "history", t("System DNS after TUN Mode is disabled"))}
            </span>
          </div>
          <div class="cfw-row-right">
            <span class="cfw-link-value">${escapeHtml(tunnelValueLabel(engine))}</span>
            ${tunnelRecoveryAction}
            ${tunnelCancellationAction}
            ${tunnelApprovalNote}
            ${tunnelReason ? renderRowNote(t("Unavailable"), tunnelReason) : ""}
            ${renderInlineSwitch("tunMode", t("TUN Mode"), {
              reason: tunnelReason,
              disabled: state.engineMutationBusy,
              allowDisableWhenUnavailable: !state.migrationHandoff,
            })}
          </div>
        </div>

        <div class="cfw-row">
          <div class="cfw-row-left">
            <span>${escapeHtml(t("Mixin"))}</span>
            <span class="general-icons">
              ${generalIconButton("mixin-info", "info", REASONS.mixin)}
            </span>
          </div>
          <div class="cfw-row-right">
            ${renderRowNote(t("Unavailable"), REASONS.mixin)}
            ${renderInlineSwitch("mixin", t("Mixin"), { reason: REASONS.mixin })}
          </div>
        </div>

        <div class="cfw-row">
          <div class="cfw-row-left">${escapeHtml(t("System Proxy"))}</div>
          <div class="cfw-row-right">
            <span class="cfw-link-value">${escapeHtml(systemProxyValueLabel(engine))}</span>
            ${proxyRecoveryAction}
            ${proxyCancellationAction}
            ${proxyReason ? renderRowNote(t("Unavailable"), proxyReason) : ""}
            ${renderInlineSwitch("systemProxy", t("System Proxy"), {
              reason: proxyReason,
              disabled: state.engineMutationBusy,
              allowDisableWhenUnavailable: !state.migrationHandoff,
            })}
          </div>
        </div>

        <div class="cfw-row">
          <div class="cfw-row-left">${escapeHtml(t(presentation.startAtLogin))}</div>
          <div class="cfw-row-right">${renderInlineSwitch("startAtLogin", t(presentation.startAtLogin), { reason: launchAtLogin.reason, title: launchAtLogin.hint })}</div>
        </div>
      </section>
    </div>
  `;
}
;
}
