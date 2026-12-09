//! Address lookups through the engine's resolver: the query each one sends,
//! and how the engine's reply becomes addresses or an error.

use std::net::IpAddr;
use std::time::Duration;

use super::*;
use crate::test_support::Reply;

/// An A reply as the pinned engine writes it: the CNAME chain, then the
/// addresses it leads to.
const CNAME_THEN_A: &str = r#"{"Status":0,"Question":[{"Name":"sub.example.","Qtype":1,"Qclass":1}],"Server":"internal","TC":false,"RD":true,"RA":true,"AD":false,"CD":false,"Answer":[{"name":"sub.example.","type":5,"TTL":60,"data":"edge.example."},{"name":"edge.example.","type":1,"TTL":60,"data":"93.184.216.34"},{"name":"edge.example.","type":1,"TTL":60,"data":"93.184.216.35"}]}"#;
const AAAA: &str = r#"{"Status":0,"Server":"internal","Answer":[{"name":"sub.example.","type":28,"TTL":60,"data":"2606:2800:220:1::248"},{"name":"sub.example.","type":28,"TTL":60,"data":"::ffff:93.184.216.36"}]}"#;

fn addresses(values: &[&str]) -> Vec<IpAddr> {
    values
        .iter()
        .map(|value| value.parse().expect("address"))
        .collect()
}

#[tokio::test]
async fn a_lookup_asks_for_one_record_type_and_keeps_only_its_addresses() {
    let fixture = FakeController::start(|request| {
        if request.target.ends_with("&type=AAAA") {
            Reply::json(200, AAAA)
        } else {
            Reply::json(200, CNAME_THEN_A)
        }
    })
    .await;
    let client = fixture.client(Some("secret"));

    assert_eq!(
        client
            .lookup("sub.example", AddressRecord::A)
            .await
            .unwrap(),
        addresses(&["93.184.216.34", "93.184.216.35"])
    );
    assert_eq!(
        client
            .lookup("a b&type=A.example", AddressRecord::Aaaa)
            .await
            .unwrap(),
        addresses(&["2606:2800:220:1::248", "::ffff:93.184.216.36"])
    );
    assert_eq!(
        request_lines(&fixture),
        [
            "GET /dns/query?name=sub.example&type=A",
            "GET /dns/query?name=a%20b%26type%3DA.example&type=AAAA",
        ]
    );
    assert!(
        fixture
            .requests()
            .iter()
            .all(|request| request.header("authorization") == Some("Bearer secret"))
    );
}

#[tokio::test]
async fn an_answer_without_address_records_is_no_address_not_an_error() {
    for reply in [
        r#"{"Status":0,"Server":"internal"}"#,
        r#"{"Status":0,"Answer":[{"name":"sub.example.","type":5,"TTL":60,"data":"edge.example."}]}"#,
        // An address of the other family is not an answer to this query.
        r#"{"Status":0,"Answer":[{"name":"sub.example.","type":28,"TTL":60,"data":"2606:2800:220:1::248"}]}"#,
    ] {
        let fixture = FakeController::start(move |_| Reply::json(200, reply)).await;
        assert_eq!(
            fixture
                .client(None)
                .lookup("sub.example", AddressRecord::A)
                .await
                .unwrap(),
            Vec::<IpAddr>::new(),
            "{reply}"
        );
    }
}

#[tokio::test]
async fn a_failure_response_code_fails_the_lookup() {
    for (code, reply) in [
        (2, r#"{"Status":2,"Server":"internal"}"#),
        (
            3,
            r#"{"Status":3,"Answer":[{"name":"sub.example.","type":1,"TTL":60,"data":"93.184.216.34"}]}"#,
        ),
        (5, r#"{"Status":5}"#),
    ] {
        let fixture = FakeController::start(move |_| Reply::json(200, reply)).await;
        let error = fixture
            .client(None)
            .lookup("sub.example", AddressRecord::A)
            .await
            .unwrap_err();
        assert!(
            matches!(error, ControllerError::DnsResponseCode { code: found } if found == code),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            format!("controller DNS lookup answered with response code {code}")
        );
    }
}

#[tokio::test]
async fn an_address_record_that_holds_no_address_of_its_family_fails_the_lookup() {
    for (record, data) in [
        (AddressRecord::A, "not-an-address"),
        (AddressRecord::A, "2606:2800:220:1::248"),
        (AddressRecord::A, "93.184.216.34 "),
        (AddressRecord::Aaaa, "93.184.216.34"),
        (AddressRecord::Aaaa, ""),
    ] {
        let type_number = if record == AddressRecord::A { 1 } else { 28 };
        let reply = format!(
            r#"{{"Status":0,"Answer":[{{"name":"sub.example.","type":{type_number},"TTL":60,"data":{}}}]}}"#,
            serde_json::to_string(data).expect("JSON string")
        );
        let fixture = FakeController::start(move |_| Reply::json(200, reply.clone())).await;
        let error = fixture
            .client(None)
            .lookup("sub.example", record)
            .await
            .unwrap_err();
        let name = if record == AddressRecord::A {
            "A"
        } else {
            "AAAA"
        };
        assert!(
            matches!(error, ControllerError::MalformedDnsAnswer { record: found } if found == name),
            "{data:?}: {error:?}"
        );
        assert_eq!(
            error.to_string(),
            format!("controller DNS lookup returned a malformed {name} record")
        );
    }
}

#[tokio::test]
async fn the_engines_own_failure_and_an_unreadable_reply_are_errors() {
    let fixture =
        FakeController::start(|_| Reply::json(500, r#"{"message":"exchange failed"}"#)).await;
    let error = fixture
        .client(None)
        .lookup("sub.example", AddressRecord::A)
        .await
        .unwrap_err();
    assert!(
        matches!(&error, ControllerError::Status { status: 500, body } if body.contains("exchange failed")),
        "{error:?}"
    );

    for reply in [r#"not JSON"#, r#"{"Answer":[]}"#, r#"{"Status":-1}"#] {
        let fixture = FakeController::start(move |_| Reply::json(200, reply)).await;
        let error = fixture
            .client(None)
            .lookup("sub.example", AddressRecord::A)
            .await
            .unwrap_err();
        assert!(
            matches!(error, ControllerError::Json(_)),
            "{reply}: {error:?}"
        );
    }
}

/// The client's own limit for other requests is 2 seconds; a lookup waits for
/// the engine's DNS deadline instead.
#[tokio::test]
async fn a_lookup_outlasts_the_client_deadline_of_other_requests() {
    let fixture = FakeController::start(|_| {
        Reply::json(200, r#"{"Status":0,"Answer":[{"name":"sub.example.","type":1,"TTL":60,"data":"93.184.216.34"}]}"#)
            .after(Duration::from_millis(2_400))
    })
    .await;
    let client = fixture.client(None);
    assert_eq!(
        client
            .lookup("sub.example", AddressRecord::A)
            .await
            .unwrap(),
        addresses(&["93.184.216.34"])
    );
    assert!(
        client
            .version()
            .await
            .unwrap_err()
            .to_string()
            .contains("HTTP request failed")
    );
}
