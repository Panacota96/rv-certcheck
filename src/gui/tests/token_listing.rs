use rv_certcheck_core::certs::TokenInfo;
use rv_certcheck_gui::state::{
    GuiState,
    create::{KeyMode, OpResult, Wizard},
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
