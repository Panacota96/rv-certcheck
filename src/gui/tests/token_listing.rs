use rv_certcheck_core::certs::TokenInfo;
use rv_certcheck_gui::state::{
    GuiState,
    create::{KeyForm, KeyMode, OpResult, Wizard},
};

fn started() -> GuiState {
    let mut s = GuiState::default();
    s.create.out_dir = ".".into();
    s.create.token_module = "a.dll".into();
    s.create_list_tokens().unwrap();
    s
}

fn result() -> OpResult {
    let mut r = OpResult::default();
    r.outcome.command = "tokens list".into();
    r.outcome.ok = true;
    r.tokens = Some(vec![TokenInfo {
        token_present: true,
        serial: Some("123".into()),
        ..Default::default()
    }]);
    r
}

#[test]
fn changed_module_blocks_stale_pick() {
    let mut s = started();
    s.create_finish(result());
    s.create.token_module = "b.dll".into();
    s.create_use_token(Wizard::Csr, "123");
    assert!(s.create.csr.key.token_serial.is_empty());
    assert!(s.create.tokens.is_empty());
}

#[test]
fn late_list_is_discarded() {
    let mut s = started();
    s.create.token_module = "b.dll".into();
    s.create_finish(result());
    assert!(s.create.tokens.is_empty());
}

#[test]
fn failed_refresh_clears_list() {
    let mut s = started();
    s.create_finish(result());
    s.create_list_tokens().unwrap();
    let mut failure = OpResult::default();
    failure.outcome.command = "tokens list".into();
    s.create_finish(failure);
    assert!(s.create.tokens.is_empty());
}

#[test]
fn pick_uses_clean_listing_path_and_preserves_pair() {
    let mut s = started();
    s.create.token_module = " \"a.dll\" ".into();
    s.create_finish(result());
    s.create_use_token(Wizard::Csr, "123");
    s.create.token_module = "b.dll".into();
    s.create_set_key_mode(Wizard::Csr, KeyMode::File);
    s.create_set_key_mode(Wizard::Csr, KeyMode::Token);
    assert_eq!(s.create.csr.key.token_serial, "123");
    assert_eq!(s.create.csr.key.module, "a.dll");
}

#[test]
fn unlisted_serial_is_rejected() {
    let mut s = started();
    s.create_finish(result());
    s.create_use_token(Wizard::Issue, "999");
    assert!(s.create.issue.key.token_serial.is_empty());
}

#[test]
fn mode_change_does_not_pair_existing_serial_with_new_path() {
    let mut s = started();
    s.create_finish(result());
    s.create_use_token(Wizard::Csr, "123");
    s.create.csr.key.module.clear();
    s.create.token_module = "b.dll".into();
    s.create_set_key_mode(Wizard::Csr, KeyMode::File);
    s.create_set_key_mode(Wizard::Csr, KeyMode::Token);
    assert!(s.create.csr.key.module.is_empty());
}

#[test]
fn returning_to_original_path_does_not_restore_pending_list() {
    let mut s = started();
    s.create.token_module = "b.dll".into();
    assert!(s.create.current_tokens().is_empty());
    s.create.token_module = "a.dll".into();
    s.create_finish(result());
    assert!(s.create.current_tokens().is_empty());
}

fn list(s: &mut GuiState, module: &str, serial: &str) {
    s.create.token_module = module.into();
    s.create_list_tokens().unwrap();
    let mut r = result();
    r.tokens.as_mut().unwrap()[0].serial = Some(serial.into());
    s.create_finish(r);
}

fn key(s: &mut GuiState, w: Wizard) -> &mut KeyForm {
    match w {
        Wizard::NewRoot => &mut s.create.root.key,
        Wizard::Import => &mut s.create.import.key,
        Wizard::Issue => &mut s.create.issue.key,
        _ => &mut s.create.csr.key,
    }
}

const FORMS: [Wizard; 4] = [Wizard::NewRoot, Wizard::Import, Wizard::Issue, Wizard::Csr];

#[test]
fn second_pick_from_another_module_needs_a_fresh_pin() {
    // The same serial twice: two modules can both see one token, or claim to.
    for second in ["456", "123"] {
        let mut s = started();
        list(&mut s, "a.dll", "123");
        s.create_use_token(Wizard::Csr, "123");
        s.create.csr.key.pin.buffer().push_str("0000");
        list(&mut s, "b.dll", second);
        s.create_use_token(Wizard::Csr, second);
        assert_eq!(s.create.csr.key.module, "b.dll");
        assert_eq!(s.create.csr.key.token_serial, second);
        assert!(s.create.csr.key.pin.is_empty());
    }
}

#[test]
fn picking_the_same_token_again_keeps_the_pin() {
    let mut s = started();
    list(&mut s, "a.dll", "123");
    s.create_use_token(Wizard::Csr, "123");
    s.create.csr.key.pin.buffer().push_str("0000");
    s.create_use_token(Wizard::Csr, "123");
    s.create.csr.key.sync_pin();
    assert!(!s.create.csr.key.pin.is_empty());
}

#[test]
fn pick_fills_only_the_chosen_form() {
    for w in FORMS {
        let mut s = started();
        list(&mut s, "a.dll", "123");
        s.create_use_token(w, "123");
        for other in FORMS {
            let expected = if other == w { "123" } else { "" };
            assert_eq!(key(&mut s, other).token_serial, expected, "{w:?} {other:?}");
        }
    }
}

#[test]
fn absent_token_is_refused() {
    let mut s = started();
    let mut r = result();
    r.tokens.as_mut().unwrap()[0].token_present = false;
    s.create_finish(r);
    s.create_use_token(Wizard::Csr, "123");
    assert!(s.create.csr.key.token_serial.is_empty());
}

#[test]
fn module_edit_wipes_pin_and_picked_serial() {
    for w in FORMS {
        let mut s = started();
        list(&mut s, "a.dll", "123");
        s.create_use_token(w, "123");
        let k = key(&mut s, w);
        k.pin.buffer().push_str("0000");
        k.sync_pin();
        assert!(!k.pin.is_empty(), "unchanged fields keep the PIN");
        k.module = "b.dll".into();
        k.sync_pin();
        assert!(k.pin.is_empty() && k.token_serial.is_empty());
    }
}

#[test]
fn typed_serial_survives_a_module_edit_but_the_pin_does_not() {
    let mut s = GuiState::default();
    let k = &mut s.create.csr.key;
    k.module = "a.dll".into();
    k.token_serial = "123".into();
    k.sync_pin();
    k.pin.buffer().push_str("0000");
    k.module = "b.dll".into();
    k.sync_pin();
    assert_eq!(k.token_serial, "123");
    assert!(k.pin.is_empty());
    k.pin.buffer().push_str("0000");
    k.token_serial = "456".into();
    k.sync_pin();
    assert!(k.pin.is_empty());
}

#[test]
fn listing_another_module_leaves_the_picked_form_unchanged() {
    let mut s = started();
    list(&mut s, "a.dll", "123");
    s.create_use_token(Wizard::Csr, "123");
    s.create.csr.key.pin.buffer().push_str("0000");
    list(&mut s, "b.dll", "456");
    let k = &mut s.create.csr.key;
    k.sync_pin();
    assert_eq!(
        (k.module.as_str(), k.token_serial.as_str()),
        ("a.dll", "123")
    );
    assert!(!k.pin.is_empty());
}

#[test]
fn ca_secrets_are_wiped_when_the_ca_folder_changes() {
    let mut s = GuiState::default();
    s.create.ca_entry = "A".into();
    s.create.sync_ca_secrets();
    s.create.issue.ca_secret.buffer().push_str("0000");
    s.create.crl.ca_secret.buffer().push_str("0000");
    s.create.sync_ca_secrets();
    assert!(!s.create.issue.ca_secret.is_empty() && !s.create.crl.ca_secret.is_empty());
    s.create.ca_entry = "B".into();
    s.create.sync_ca_secrets();
    assert!(s.create.issue.ca_secret.is_empty() && s.create.crl.ca_secret.is_empty());
}

#[test]
fn edit_just_before_submission_never_sends_the_old_pin() {
    let mut s = started();
    s.create_set_wizard(Some(Wizard::Csr));
    list(&mut s, "a.dll", "123");
    s.create_use_token(Wizard::Csr, "123");
    s.create.csr.key.pin.buffer().push_str("0000");
    s.create.csr.key.module = "b.dll".into();
    // No frame is drawn between the edit and the submission.
    assert!(s.create_prepare().is_err());
    assert!(s.create.csr.key.pin.is_empty());
}

#[test]
fn listed_and_prepared_paths_are_the_same() {
    for typed in ["\" \"a b.dll\" \"", " \"a b.dll\" ", "a b.dll"] {
        let mut s = started();
        list(&mut s, typed, "123");
        s.create_use_token(Wizard::Csr, "123");
        assert_eq!(s.create.csr.key.module, "a b.dll");
        assert_eq!(s.create.csr.key.describe()["pkcs11_module"], "a b.dll");
    }
}

#[test]
fn discarded_listing_says_so() {
    for lang in ["en", "es", "fr"] {
        let mut s = started();
        s.ui_lang = lang.into();
        s.create.token_module = "b.dll".into();
        s.create_finish(result());
        let first = s.create.last.as_ref().unwrap().summary[0].clone();
        assert_ne!(first, "tokens_discarded");
        assert!(!first.is_empty());
        list(&mut s, "b.dll", "123");
        assert!(!s.create.last.as_ref().unwrap().summary.contains(&first));
    }
}
