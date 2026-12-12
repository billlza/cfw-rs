use super::{
    AutomationPreferences, ManagedAutomation,
    policy::{NetworkEdge, NetworkRule},
    report,
};
use std::{sync::atomic::Ordering, time::Duration};
use tauri::{AppHandle, Manager};
use tokio::sync::watch;

#[derive(Clone, Default)]
pub(super) struct NetworkPolicy {
    pub(super) rules: Vec<NetworkRule>,
    intent_revision: u64,
}

pub(super) fn publish(
    sender: &watch::Sender<NetworkPolicy>,
    settings: &AutomationPreferences,
    revision: u64,
) {
    sender.send_if_modified(|policy| {
        let rules = settings.active_rules();
        if policy.rules == rules {
            return false;
        }
        *policy = NetworkPolicy {
            rules: rules.to_vec(),
            intent_revision: revision,
        };
        true
    });
}

pub(super) fn start(app: AppHandle) {
    let mut preferences = app.state::<ManagedAutomation>().network_policy.subscribe();
    tauri::async_runtime::spawn(async move {
        let engine = app.state::<crate::engine::ManagedEngine>();
        let mut edge = NetworkEdge::default();
        let mut configuration = preferences.borrow_and_update().clone();
        let mut candidate_revision = Ok(configuration.intent_revision);
        loop {
            tokio::select! {
                biased;
                changed = preferences.changed() => {
                    if changed.is_err() { break; }
                    configuration = preferences.borrow_and_update().clone();
                    edge = NetworkEdge::default();
                    candidate_revision = Ok(configuration.intent_revision);
                    continue;
                }
                _ = tokio::time::sleep(Duration::from_secs(5)), if !configuration.rules.is_empty() => {}
            }
            if app
                .state::<ManagedAutomation>()
                .blocked
                .load(Ordering::Acquire)
            {
                continue;
            }
            let observed_revision = engine.mode_intent_revision();
            let observed =
                tauri::async_runtime::spawn_blocking(cfw_platform::current_network_context).await;
            let network = match observed {
                Ok(Ok(network)) => network,
                Ok(Err(error)) => {
                    edge.uncertain();
                    report(&app, error.to_string());
                    continue;
                }
                Err(error) => {
                    edge.uncertain();
                    report(
                        &app,
                        format!("network observation did not complete: {error}"),
                    );
                    continue;
                }
            };
            if !matches!(preferences.has_changed(), Ok(false)) {
                continue;
            }
            if edge.changed_network(network.as_ref()) {
                candidate_revision = observed_revision;
            }
            let Some(mode) = edge.observe(network, &configuration.rules) else {
                continue;
            };
            let snapshot = engine.coordinator.snapshot();
            if snapshot.desired_mode == mode {
                continue;
            }
            let transition = async {
                let revision = candidate_revision.map_err(|error| error.to_string())?;
                let lease = engine
                    .begin_automatic_mode_change(mode, revision)
                    .await
                    .map_err(|error| error.to_string())?;
                if engine.coordinator.snapshot() != snapshot
                    || !matches!(preferences.has_changed(), Ok(false))
                {
                    return Err("network rule was superseded by a newer user operation".to_string());
                }
                crate::engine::apply_admitted_engine_mode(
                    &engine,
                    &app.state(),
                    &app.state(),
                    mode,
                    lease,
                )
                .await
                .map(|_| ())
            }
            .await;
            if let Err(error) = transition {
                report(&app, format!("network rule could not be applied: {error}"))
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::automation::policy::{NetworkMatch, ShortcutAction, ShortcutBinding};
    use cfw_engine_api::EngineMode;

    #[test]
    fn only_a_change_to_effective_rules_rearms_automation() {
        let (sender, mut receiver) = watch::channel(NetworkPolicy::default());
        let mut settings = AutomationPreferences {
            network_enabled: true,
            network_rules: vec![NetworkRule {
                network: NetworkMatch::Wifi,
                mode: EngineMode::Tunnel,
            }],
            ..Default::default()
        };
        publish(&sender, &settings, 5);
        assert_eq!(receiver.borrow_and_update().intent_revision, 5);
        settings.shortcuts.push(ShortcutBinding {
            action: ShortcutAction::ShowDashboard,
            shortcut: "Control+F9".into(),
        });
        publish(&sender, &settings, 7);
        assert!(!receiver.has_changed().unwrap());
        assert_eq!(receiver.borrow().intent_revision, 5);
        settings.network_enabled = false;
        publish(&sender, &settings, 9);
        assert!(receiver.borrow_and_update().rules.is_empty());
        settings.network_enabled = true;
        publish(&sender, &settings, 11);
        assert!(receiver.has_changed().unwrap());
        assert_eq!(receiver.borrow_and_update().intent_revision, 11);
        settings.network_rules[0].mode = EngineMode::Off;
        publish(&sender, &settings, 12);
        assert_eq!(receiver.borrow_and_update().rules[0].mode, EngineMode::Off);
    }
}
