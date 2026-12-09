//! Tests that take a lock without waiting for it run alone, each in a process
//! of its own.
//!
//! An flock belongs to an open file description. A child that another thread
//! starts with `posix_spawn` refers to every description of its parent,
//! close-on-exec ones included, until its exec, and so holds their locks until
//! then. Tests of this binary start processes, so a test that releases a lock
//! and takes it again at once can find it still held for a moment. A lock that
//! is taken without waiting is therefore refused in the process that runs the
//! whole suite: a test that takes one runs alone in a process that starts
//! nothing else.

use std::process::Command;

/// Names the one test that the process was started for.
const ALONE: &str = "CFM_TEST_ALONE";

/// Runs the calling test alone in a process of its own, unless this is that
/// process.
///
/// In the process that runs the suite, this starts the test binary for this
/// one test, asserts that the test ran there and passed, and returns `true`:
/// the test then returns at once. In the process started for the test it
/// returns `false`, and the test goes on with its checks. The test is named by
/// its thread, which libtest names after the test.
pub(crate) fn ran_alone_elsewhere() -> bool {
    let test = std::thread::current()
        .name()
        .expect("libtest names the thread of a test after the test")
        .to_owned();
    match std::env::var_os(ALONE) {
        Some(alone) if alone == test.as_str() => return false,
        Some(alone) => panic!("{test} runs in the process started for {alone:?}"),
        None => {}
    }
    let output = Command::new(std::env::current_exe().expect("test executable"))
        .args(["--exact", &test, "--nocapture", "--test-threads=1"])
        .env(ALONE, &test)
        .output()
        .expect("start the test alone");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("test result: ok. 1 passed;"),
        "{test} failed alone in a process of its own:\n{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    true
}

/// Refuses a lock taken without waiting in the process that runs the whole
/// suite; see this module's documentation.
pub(crate) fn assert_alone() {
    assert!(
        std::env::var_os(ALONE).is_some(),
        "{} takes a lock without waiting, so it must run alone: begin it with \
         `if crate::test_isolation::ran_alone_elsewhere() {{ return; }}`",
        std::thread::current().name().unwrap_or("this test")
    );
}

#[test]
#[should_panic(expected = "failed alone in a process of its own")]
fn a_test_that_fails_alone_fails_in_the_suite() {
    if ran_alone_elsewhere() {
        return;
    }
    panic!("the checks that ran alone failed");
}
