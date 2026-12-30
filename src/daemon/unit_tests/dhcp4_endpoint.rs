// SPDX-License-Identifier: Apache-2.0

use zyri::LinkId;

use super::SessionKey;

fn key(link_name: &str) -> SessionKey {
    SessionKey {
        link: LinkId::new(2),
        link_name: link_name.to_owned(),
        network_key: "wired:mac:9c69d3797b48".to_owned(),
        profile_generation: 1,
        route_metric: 100,
    }
}

#[test]
fn rename_changes_key_but_is_only_a_link_name_change() {
    let old = key("eth0");
    let next = key("usbc");
    assert_ne!(old, next);
    assert!(old.only_link_name_changed(&next));
}

#[test]
fn network_change_requires_a_full_stop_instead_of_rename_replace() {
    let old = key("eth0");
    let mut next = key("usbc");
    next.network_key = "wired:mac:001122334455".to_owned();
    assert!(!old.only_link_name_changed(&next));
}
