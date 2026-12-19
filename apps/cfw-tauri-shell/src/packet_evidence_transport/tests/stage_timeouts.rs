//! The real stage deadline gates restoration over a socket pair. A collector
//! may still be finishing the test when the host has restored the baseline.
use super::super::proxy::{cancellation, validate_host_failed};
use super::*;
use crate::engine::packet_evidence::execute_timed_capture;

const CASE: &str = "dns-a-primary";

fn complete(session: &str, sequence: u32, document: &str) -> CollectorStageResponse {
    CollectorStageResponse::Complete(CollectorStageComplete {
        case_id: CASE.into(),
        document: document.into(),
        schema_version: PROTOCOL_VERSION,
        sequence,
        session_id: session.into(),
    })
}

async fn check_delayed_replies(
    session: &str,
    stage: CollectorStage,
    frames: &[&CollectorStageResponse],
    expected: &str,
) {
    let expect_test = matches!(stage, CollectorStage::Test);
    let pair = UnixStream::pair().unwrap();
    let writer = pair.1.try_clone().unwrap();
    let (app, mut collector, peer) = async_channels(pair);
    let request = app_ticket_request(now_unix_ms().unwrap(), peer, session);
    let directory = tempdir().unwrap();
    let tickets = ticket_store(directory.path());
    let mut replay = SessionReplayGuard::default();
    let host = run_app_protocol(
        app,
        peer,
        &mut replay,
        &tickets,
        u32::MAX,
        |case, stages| execute_timed_capture(expect_test, case, stages),
    );
    let exercise = async {
        send_ticketed_app_request(&mut collector, &request).await;
        let baseline: HostBaselineObserved = collector.receive().await.unwrap();
        validate_host_baseline(&baseline, session, CASE).unwrap();
        let test = if expect_test {
            collector
                .send(&complete(
                    session,
                    CAPTURE_STARTED_SEQUENCE,
                    "cfw-packet-collector-capture-started-v5",
                ))
                .await
                .unwrap();
            let test: HostTestObserved = collector.receive().await.unwrap();
            validate_host_test(&test, &baseline, session, CASE).unwrap();
            Some(test)
        } else {
            None
        };
        // Withhold the pending stage until restoration has completed.
        let restored: HostBaselineRestored = collector.receive().await.unwrap();
        validate_host_restored(&restored, &baseline, test.as_ref(), session, CASE).unwrap();
        for frame in frames {
            collector.send(frame).await.unwrap();
        }
        writer.shutdown(std::net::Shutdown::Write).unwrap();
        let HostFinalResponse::Failed(failure) = collector.receive().await.unwrap() else {
            panic!("timed-out capture published a success")
        };
        validate_host_failed(&failure, session, CASE).unwrap();
        assert_eq!(failure.code, expected);
    };
    let (delivered, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(host, exercise)
    })
    .await
    .expect("bounded terminal cleanup");
    delivered.expect("host delivered its typed failure");
}

#[tokio::test]
async fn delayed_test_responses_never_replace_terminal_cleanup_or_turn_a_timeout_into_success() {
    let session = "1".repeat(64);
    let submitted = complete(
        &session,
        TEST_SUBMITTED_SEQUENCE,
        "cfw-packet-collector-test-submitted-v5",
    );
    let cancelled = cancellation(
        &session,
        CASE,
        TEST_SUBMITTED_SEQUENCE,
        "cfw-packet-collector-test-submit-failed-v5",
    );
    let cleanup = complete(
        &session,
        CAPTURE_COMPLETED_SEQUENCE,
        "cfw-packet-collector-capture-completed-v5",
    );
    let mut rejected = cancellation(
        &session,
        CASE,
        CAPTURE_COMPLETED_SEQUENCE,
        "cfw-packet-collector-capture-complete-failed-v5",
    );
    if let CollectorStageResponse::Failed(failed) = &mut rejected {
        failed.code = "archive_failed".into();
    }
    let other = complete(
        &"2".repeat(64),
        TEST_SUBMITTED_SEQUENCE,
        "cfw-packet-collector-test-submitted-v5",
    );
    let wrong = complete(
        &session,
        TEST_SUBMITTED_SEQUENCE,
        "cfw-packet-collector-capture-completed-v5",
    );
    for (frames, expected) in [
        (vec![&cleanup], "capture_timeout"),
        (vec![&submitted, &cleanup], "capture_timeout"),
        (vec![&cancelled, &cleanup], "capture_cancelled"),
        (vec![&cancelled, &rejected], "capture_archive_failed"),
        (vec![&cancelled], "capture_control_failed"),
        (vec![&submitted, &submitted], "capture_control_failed"),
        (vec![&other], "capture_control_failed"),
        (vec![&wrong], "capture_control_failed"),
    ] {
        check_delayed_replies(&session, CollectorStage::Test, &frames, expected).await;
    }
}

#[tokio::test]
async fn delayed_start_response_cannot_admit_a_test_after_the_deadline() {
    let session = "3".repeat(64);
    let started = complete(
        &session,
        CAPTURE_STARTED_SEQUENCE,
        "cfw-packet-collector-capture-started-v5",
    );
    let cleanup = complete(
        &session,
        CAPTURE_COMPLETED_SEQUENCE,
        "cfw-packet-collector-capture-completed-v5",
    );
    check_delayed_replies(
        &session,
        CollectorStage::Start,
        &[&started, &cleanup],
        "capture_timeout",
    )
    .await;
}
