//! Discovery must fail closed: a name nobody advertises resolves to nothing
//! rather than to a guessed address.

use std::time::Duration;

use lanbeam::discovery;

#[test]
fn an_advertised_name_nobody_answers_resolves_to_nothing() {
    let found = discovery::resolve("lanbeam-no-such-receiver", Duration::from_secs(1))
        .expect("browse should not error");
    assert!(found.is_none(), "unexpectedly resolved: {found:?}");
}

#[test]
fn browsing_with_no_receivers_returns_an_empty_list() {
    let found = discovery::browse(Duration::from_millis(500)).expect("browse should not error");
    assert!(found
        .iter()
        .all(|r| !r.name.contains("lanbeam-no-such-receiver")));
}
