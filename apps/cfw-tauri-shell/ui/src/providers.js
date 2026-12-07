import { t } from "./i18n.js";
import { escapeHtml, errorText, formatRelativeUpdated } from "./text-format.js";
import { providerActionKey, providerBatchSummary, providerBatchSucceeded } from "./provider-results.js";

// Resource operations are bound to the selected profile, not a transient core
// generation. An accepted online update deliberately changes that generation.
export function createProviderUI({ state, invoke, appendLog, renderPage, refreshProfile }) {
  let selectionEpoch = 0;
  let snapshotEpoch = 0;
  let profileChanges = 0;
  let loadedSnapshot = null;
  let renderedSnapshot = null;
  const profileId = () => state.profiles.find((profile) => profile.active)?.id ?? null;
  const token = () => ({ profileId: profileId(), epoch: selectionEpoch });
  const current = (value) => value?.profileId === profileId() && value?.epoch === selectionEpoch;

  function beginProviderProfileChange() {
    profileChanges += 1;
    if (state.activePage === "providers") renderPage();
    return () => {
      profileChanges -= 1;
      if (state.activePage === "providers") renderPage();
    };
  }

  function providerSelectionChanged() {
    selectionEpoch += 1;
    snapshotEpoch += 1;
    loadedSnapshot = null;
    state.providers = [];
    state.ruleProviders = [];
    state.providerCapabilityError = null;
  }

  function canOperate(shown) {
    return profileChanges === 0 && shown === loadedSnapshot && current(shown)
      && state.engine.providerManagementAvailable === true
      && !state.profilesUnavailableReason && !state.providerCapabilityError;
  }

  function operationPending(update) {
    if (state.providerBulkActions.has(update ? "update-all-providers" : "health-check-all")) return true;
    return [...state.providerActions].some((key) =>
      update ? key.startsWith("proxy-update:") || key.startsWith("rule-update:") : key.startsWith("proxy-health:"));
  }
  function applyProvidersSnapshot(snapshot) {
    if (!Array.isArray(snapshot?.proxy_providers) || !Array.isArray(snapshot?.rule_providers)) throw new TypeError("provider snapshot is invalid");
    const common = (provider) => ({ name: provider.name, type: provider.kind, vehicle: provider.vehicle_type,
      updated: provider.extra?.updated_epoch_secs ? formatRelativeUpdated(provider.extra.updated_epoch_secs) : provider.updated_at ?? t("unknown"),
      updatable: provider.extra?.updatable === true, error: provider.extra?.update_error ?? null,
    });
    state.providers = snapshot.proxy_providers.map((provider) => ({ ...common(provider),
      health: provider.extra?.health ?? t("Not tested"), proxies: provider.proxies?.length ?? 0,
    }));
    state.ruleProviders = snapshot.rule_providers.map((provider) => ({ ...common(provider),
      behavior: provider.behavior ?? provider.vehicle_type, rules: provider.rules?.length ?? 0,
    }));
    state.providerCapabilityError = null;
  }
  async function loadProvidersSnapshot() {
    const captured = token();
    const epoch = ++snapshotEpoch;
    if (!captured.profileId || state.engine.providerManagementAvailable !== true) {
      loadedSnapshot = null;
      state.providers = []; state.ruleProviders = [];
      state.providerCapabilityError = state.engine.providerManagementAvailable === true ? null : t("Provider management is unavailable in this application.");
      return false;
    }
    try {
      const snapshot = await invoke("providers_snapshot", { expectedProfileId: captured.profileId });
      if (!current(captured) || epoch !== snapshotEpoch) return false;
      applyProvidersSnapshot(snapshot);
      loadedSnapshot = captured;
      return true;
    } catch (error) {
      if (!current(captured) || epoch !== snapshotEpoch) return false;
      state.providerCapabilityError = errorText(error);
      appendLog("error", "provider", state.providerCapabilityError);
      return false;
    }
  }
  async function run(action, key, bulk, operation, changesProfile, captured) {
    if (!canOperate(captured)) {
      appendLog("info", "provider", t("{action} requires an available selected profile", { action }));
      return;
    }
    if (operationPending(changesProfile)) return;
    const pending = bulk ? state.providerBulkActions : state.providerActions;
    pending.add(key); renderPage();
    try {
      const result = await operation(captured.profileId);
      if (!current(captured)) return;
      if (changesProfile) await refreshProfile();
      else await loadProvidersSnapshot();
      if (!current(captured)) return;
      appendLog(result ? (providerBatchSucceeded(result) ? "info" : "error") : "info", "provider",
        result ? providerBatchSummary(action, result) : t("{action} completed", { action: action }));
    } catch (error) {
      if (!current(captured)) return;
      appendLog("error", "provider", t("{action} failed: {error}", { action: action, error: errorText(error) }));
      await loadProvidersSnapshot();
    } finally {
      pending.delete(key);
      renderPage();
    }
  }
  function bindProviderButtons() {
    const shown = renderedSnapshot;
    document.querySelectorAll("[data-provider-update], [data-rule-provider-update]").forEach((button) => {
      button.addEventListener("click", async (event) => {
        const { providerUpdate, ruleProviderUpdate } = event.currentTarget.dataset;
        const name = providerUpdate ?? ruleProviderUpdate;
        await run(t("{name} update", { name: name }), providerActionKey(providerUpdate ? "proxy-update" : "rule-update", name), false,
          (expectedProfileId) => providerUpdate
            ? invoke("update_proxy_provider", { name, expectedProfileId })
            : invoke("update_rule_provider", { name, expectedProfileId }), true, shown);
      });
    });
    document.querySelectorAll("[data-provider-health]").forEach((button) => {
      button.addEventListener("click", async (event) => {
        const name = event.currentTarget.dataset.providerHealth;
        await run(t("{name} health check", { name: name }), providerActionKey("proxy-health", name), false,
          (expectedProfileId) => invoke("health_check_proxy_provider", { name, expectedProfileId }), false, shown);
      });
    });
  }
  async function handleProviderAction(action) {
    const shown = renderedSnapshot;
    if (action === "update-all-providers") {
      await run(t("Update All"), action, true,
        (expectedProfileId) => invoke("update_all_providers", { expectedProfileId }), true, shown);
      return true;
    }
    if (action === "health-check-all") {
      await run(t("Health Check All"), action, true,
        (expectedProfileId) => invoke("health_check_all_proxy_providers", { expectedProfileId }), false, shown);
      return true;
    }
    if (action === "retry-providers") {
      if (profileChanges === 0 && profileId() && state.engine.providerManagementAvailable === true) {
        await loadProvidersSnapshot();
        renderPage();
      }
      return true;
    }
    return false;
  }
function renderProviders() {
  renderedSnapshot = loadedSnapshot;
  const updatingAll = state.providerBulkActions.has("update-all-providers");
  const healthAll = state.providerBulkActions.has("health-check-all");
  const updateBusy = operationPending(true);
  const healthBusy = operationPending(false);
  const providerUnavailable = !canOperate(renderedSnapshot);
  const providerUnavailableReason = state.providerCapabilityError
    ?? (profileId() ? t("Checking…") : t("Select a profile containing providers."));
  const canRetry = profileChanges === 0 && profileId() && state.engine.providerManagementAvailable === true
    && state.providerCapabilityError;
  return `
    <div class="providers-layout">
      <section class="panel toolbar-panel">
        <div>
          <p class="label">${escapeHtml(t("Providers"))}</p>
          <h3>${escapeHtml(t("Proxy Providers"))}</h3>
          <p class="muted">${providerUnavailable ? escapeHtml(providerUnavailableReason) : t("Resources in the selected profile. Updates retain the current configuration if validation fails.")}</p>
        </div>
        <div class="toolbar-actions">
          <button class="button" data-action="update-all-providers" ${updateBusy || providerUnavailable || ![...state.providers, ...state.ruleProviders].some((provider) => provider.updatable) ? "disabled" : ""}>${t(updatingAll ? "Updating…" : "Update All")}</button>
          <button class="button ghost" data-action="health-check-all" ${healthBusy || providerUnavailable || state.providers.length === 0 ? "disabled" : ""}>${t(healthAll ? "Checking…" : "Health Check All")}</button>
          ${canRetry ? `<button class="button ghost" data-action="retry-providers">${escapeHtml(t("Retry"))}</button>` : ""}
          <button class="button ghost" data-action="open-rules">${escapeHtml(t("Rules"))}</button>
        </div>
      </section>

      <section class="provider-section">
        <div class="section-title">${escapeHtml(t("Proxy Providers"))}</div>
        ${state.providers.length ? state.providers.map((provider) => {
          const updateKey = providerActionKey("proxy-update", provider.name);
          const healthKey = providerActionKey("proxy-health", provider.name);
          const updating = state.providerActions.has(updateKey);
          const checking = state.providerActions.has(healthKey);
          return `
            <article class="panel provider-row">
              <div>
                <p class="label">${escapeHtml(provider.vehicle)}</p>
                <h3>${escapeHtml(provider.name)}</h3>
                <p class="muted">${escapeHtml(t("Proxies: {count} · {health} · Updated: {updated}", { count: provider.proxies, health: provider.health, updated: provider.updated }))}</p>
                ${provider.error ? `<p class="error">${escapeHtml(provider.error)}</p>` : ""}
              </div>
              <div class="row-actions">
                <button class="button ghost" data-provider-update="${escapeHtml(provider.name)}" ${updateBusy || providerUnavailable || !provider.updatable ? "disabled" : ""}>${t(updating ? "Updating" : "Update")}</button>
                <button class="button" data-provider-health="${escapeHtml(provider.name)}" ${healthBusy || providerUnavailable ? "disabled" : ""}>${checking ? t("Checking") : t("Health Check")}</button>
              </div>
            </article>
          `;
        }).join("") : `
          <article class="panel provider-row empty-state">
            <div>
              <p class="label">${escapeHtml(t("Selected profile"))}</p>
              <h3>${t(providerUnavailable ? "Proxy provider management unavailable" : "No proxy providers loaded")}</h3>
              <p class="muted">${providerUnavailable ? escapeHtml(providerUnavailableReason) : t("Import a configuration containing proxy-providers to manage its nodes here.")}</p>
            </div>
          </article>
        `}
      </section>

      <section class="provider-section">
        <div class="section-title">${escapeHtml(t("Rule Providers"))}</div>
        ${state.ruleProviders.length ? state.ruleProviders.map((provider) => {
          const updateKey = providerActionKey("rule-update", provider.name);
          const updating = state.providerActions.has(updateKey);
          return `
            <article class="panel provider-row">
              <div>
                <p class="label">${escapeHtml(provider.behavior)}</p>
                <h3>${escapeHtml(provider.name)}</h3>
                <p class="muted">${escapeHtml(t("Rules: {count} · Updated: {updated}", { count: provider.rules.toLocaleString(), updated: provider.updated }))}</p>
                ${provider.error ? `<p class="error">${escapeHtml(provider.error)}</p>` : ""}
              </div>
              <div class="row-actions">
                <button class="button ghost" data-rule-provider-update="${escapeHtml(provider.name)}" ${updateBusy || providerUnavailable || !provider.updatable ? "disabled" : ""}>${t(updating ? "Updating" : "Update")}</button>
              </div>
            </article>
          `;
        }).join("") : `
          <article class="panel provider-row empty-state">
            <div>
              <p class="label">${escapeHtml(t("Selected profile"))}</p>
              <h3>${t(providerUnavailable ? "Rule provider management unavailable" : "No rule providers loaded")}</h3>
              <p class="muted">${providerUnavailable ? escapeHtml(providerUnavailableReason) : t("Import a configuration containing rule-providers to manage its rules here.")}</p>
            </div>
          </article>
        `}
      </section>
    </div>
  `;
}

  return { renderProviders, loadProvidersSnapshot, bindProviderButtons, handleProviderAction,
    beginProviderProfileChange, providerSelectionChanged };
}
