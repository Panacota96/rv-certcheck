//! The "How to use" panel (R-045): every field the GUI draws has its help in English, Spanish and French, no help
//! entry is orphaned, the registry matches the GUI source, the panel opens and closes with Escape (recorded), and
//! the quick guides' field reference is generated from the same data.
//!
//! Regenerate the guides' blocks after changing the help data:
//! `RAKVOR_BLESS_DOCS=1 cargo test -p rv-certcheck-gui --test help`.

use eframe::egui;
use rv_certcheck_core::certs::{IssueProfile, TokenInfo, TrustListKind};
use rv_certcheck_gui::app::HashInvApp;
use rv_certcheck_gui::help::{self, Catalog};
use rv_certcheck_gui::help_fields::SCREENS;
use rv_certcheck_gui::state::{
    AtChoice, EvidenceLink, GuiState, Tab,
    create::{self, KeyMode, Wizard},
};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const LANGS: &[&str] = &["en", "es", "fr"];
const CATALOG: Catalog = |l| rv_certcheck_core::i18n::catalog(l).root();

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn frame(app: &mut HashInvApp, ctx: &egui::Context, events: Vec<egui::Event>) -> egui::FullOutput {
    let raw = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(1280.0, 900.0),
        )),
        focused: true,
        events,
        ..Default::default()
    };
    let mut out = ctx.run_ui(raw, |ui| app.draw(ui));
    // Nothing is rendered: drop the font textures on purpose.
    out.textures_delta.clear();
    out
}

fn text_position(shape: &egui::Shape, label: &str) -> Option<egui::Pos2> {
    match shape {
        egui::Shape::Text(text) if text.galley.text() == label => {
            Some(text.galley.rect.translate(text.pos.to_vec2()).center())
        }
        egui::Shape::Vec(shapes) => shapes.iter().find_map(|s| text_position(s, label)),
        _ => None,
    }
}

fn click_label(a: &mut HashInvApp, ctx: &egui::Context, output: &egui::FullOutput, label: &str) {
    let pos = output
        .shapes
        .iter()
        .rev()
        .find_map(|shape| text_position(&shape.shape, label))
        .expect("help control is visible");
    let pointer = |pressed| egui::Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::NONE,
    };
    frame(a, ctx, vec![egui::Event::PointerMoved(pos)]);
    frame(a, ctx, vec![pointer(true)]);
    frame(a, ctx, vec![pointer(false)]);
}

#[test]
fn switching_help_screens_is_audited_without_switching_the_form() {
    let mut app = HashInvApp::new();
    let ctx = egui::Context::default();
    let out = frame(&mut app, &ctx, vec![]);
    click_label(&mut app, &ctx, &out, "How to use");
    for tab in [Tab::Create, Tab::TrustLists, Tab::Analyze] {
        let out = frame(&mut app, &ctx, vec![]);
        let title = CATALOG("en")["help"][tab.name()]["title"].as_str().unwrap();
        click_label(&mut app, &ctx, &out, title);
        assert_eq!(app.help().shown_screen(), tab.name());
        assert_eq!(app.state().tab, Tab::Analyze);
        let (action, details) = app.state().ui.actions.last().unwrap();
        assert_eq!(action, "ui_help_screen_selected");
        assert_eq!(details["screen"], tab.name());
        assert!(details["at_utc"].is_string());
    }
}

#[test]
fn help_data_is_complete_in_every_language_and_nothing_is_orphaned() {
    let problems = help::problems(CATALOG, SCREENS, LANGS);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    const EXTRA: &[help::Screen] = &[help::Screen {
        id: "other",
        fields: &[help::field("no_such_field", "start")],
    }];
    let p = help::problems(CATALOG, EXTRA, LANGS);
    assert!(
        p.iter()
            .any(|l| l.contains("no_such_field.meaning is missing"))
    );
    assert!(p.iter().any(|l| l.contains("help.analyze is orphaned")));
}

#[test]
fn registry_matches_the_gui_source() {
    let app = std::fs::read_to_string(root().join("src/gui/src/app.rs")).unwrap();
    let problems = help::source_problems(SCREENS, &[&app]);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    let bad = "x.field_tip(r, \"main\", \"nope\")";
    assert!(!help::source_problems(SCREENS, &[&app, bad]).is_empty());
}

#[test]
fn drawn_inputs_match_the_registry_across_tabs_and_wizards() {
    let mut drawn = BTreeSet::new();
    let mut collect = |state| {
        let mut a = HashInvApp::from_state(state);
        let ctx = egui::Context::default();
        frame(&mut a, &ctx, vec![]);
        drawn.extend(a.help().drawn());
    };
    let tmp = tempfile::tempdir().unwrap();
    let sample = root().join("examples/sample");
    let anchor = sample.join("anchors/rakvor-lab-root.crt");
    let pem = std::fs::read_to_string(&anchor).unwrap();
    let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let csv = tmp.path().join("co.csv");
    std::fs::write(&csv,format!("ecd_name,service_name,service_type,status,status_from,status_until,certificate_pem_or_b64,source_url,checked_utc\nLab ECD,Lab Root,CA,accredited,2025-01-01T00:00:00Z,,{b64},https://onac.example/lab,2026-11-01T00:00:00Z\n")).unwrap();
    let store = tmp.path().join("store").display().to_string();
    let mut trust = GuiState::default();
    trust.trust.store_dir = store.clone();
    trust.create.out_dir = tmp.path().display().to_string();
    trust.trust_set_import_list(TrustListKind::Co);
    trust.trust.import_file = csv.display().to_string();
    let result = create::execute(trust.trust_import().unwrap());
    assert!(result.outcome.ok, "{:?}", result.outcome.error);
    trust.set_tab(Tab::TrustLists);
    trust.trust_inspect(0);
    collect(trust);

    let mut s = GuiState {
        timestamp: false,
        out_dir: tmp.path().display().to_string(),
        ..Default::default()
    };
    s.add_input(sample.join("evidence"));
    s.add_anchor_file(Some(anchor));
    s.set_at(AtChoice::Date, "2026-06-01T00:00:00Z");
    let cfg = s.to_config().unwrap();
    s.start();
    rv_certcheck_core::run(
        &cfg,
        &mut |e| s.apply(e),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .unwrap();
    s.select_row(
        s.rows
            .iter()
            .position(|r| r.name == "leaf-revoked.crt")
            .unwrap(),
    );
    s.trust.store_dir = store;
    s.trust.refresh();
    s.analysis.anchor_lists.push("tl:co@test".into());
    s.analysis.crl_files.push("sample.crl".into());
    s.analysis.ocsp_files.push("sample.ocsp".into());
    s.warnings.push("test".into());
    s.evidence.push(EvidenceLink {
        index: 1,
        path: "test".into(),
        evidence_id: Some("E1".into()),
        status: "verified".into(),
    });
    collect(s);
    let mut running = GuiState::default();
    running.start();
    collect(running);
    for w in Wizard::ALL {
        let mut s = GuiState {
            tab: Tab::Create,
            ..Default::default()
        };
        s.create_set_wizard(Some(w));
        collect(s);
    }
    for w in [Wizard::NewRoot, Wizard::Import, Wizard::Issue] {
        let mut s = GuiState {
            tab: Tab::Create,
            ..Default::default()
        };
        s.create_set_wizard(Some(w));
        s.create.issue.profile = IssueProfile::TlsServer;
        s.create_set_key_mode(w, KeyMode::Token);
        list_token(&mut s, tmp.path());
        collect(s);
    }
    let mut csr = GuiState {
        tab: Tab::Create,
        ..Default::default()
    };
    csr.create_set_wizard(Some(Wizard::Issue));
    csr.create.issue.profile = IssueProfile::TlsServer;
    csr.create.issue.use_csr = true;
    collect(csr);
    let mut finished = GuiState {
        tab: Tab::Create,
        ..Default::default()
    };
    finished.create.last = Some(result.outcome);
    finished.create.last_folder = Some(tmp.path().into());
    collect(finished);
    let expected: BTreeSet<_> = SCREENS
        .iter()
        .flat_map(|s| {
            s.fields
                .iter()
                .map(move |f| (s.id.to_owned(), f.id.to_owned()))
        })
        .filter(|(_, id)| {
            cfg!(windows)
                || !(id.starts_with("browse_") || matches!(id.as_str(), "add_files" | "add_folder"))
        })
        .collect();
    assert_eq!(
        expected.symmetric_difference(&drawn).collect::<Vec<_>>(),
        Vec::<&(String, String)>::new()
    );
}

/// Lists one token the way the app does: a started listing, then its result.
fn list_token(s: &mut GuiState, out: &Path) {
    s.create.out_dir = out.display().to_string();
    s.create.token_module = "a.dll".into();
    s.create_list_tokens().unwrap();
    let mut r = create::OpResult::default();
    r.outcome.command = "tokens list".into();
    r.outcome.ok = true;
    r.tokens = Some(vec![TokenInfo {
        token_present: true,
        label: Some("test token".into()),
        serial: Some("123".into()),
        ..Default::default()
    }]);
    s.create_finish(r);
}

#[test]
fn token_rows_and_picker_follow_the_listing() {
    let tmp = tempfile::tempdir().unwrap();
    let has = |out: &egui::FullOutput, text: &str| {
        fn find(shape: &egui::Shape, text: &str) -> bool {
            match shape {
                egui::Shape::Text(t) => t.galley.text().contains(text),
                egui::Shape::Vec(v) => v.iter().any(|s| find(s, text)),
                _ => false,
            }
        }
        out.shapes.iter().any(|s| find(&s.shape, text))
    };
    for (path, listed) in [("a.dll", true), ("b.dll", false)] {
        let mut s = GuiState {
            tab: Tab::Create,
            ..Default::default()
        };
        s.create_set_wizard(Some(Wizard::NewRoot));
        s.create_set_key_mode(Wizard::NewRoot, KeyMode::Token);
        list_token(&mut s, tmp.path());
        s.create.token_module = path.into();
        let hint = CATALOG(&s.ui_lang)["ui"]["list_tokens_first"]
            .as_str()
            .unwrap()
            .to_owned();
        let ctx = egui::Context::default();
        let mut a = HashInvApp::from_state(s);
        let out = frame(&mut a, &ctx, vec![]);
        assert_eq!(has(&out, "test token (123)"), listed, "token row, {path}");
        assert_eq!(has(&out, &hint), !listed, "picker or hint, {path}");
    }
}

#[test]
fn required_fields_are_marked() {
    // Written out here on purpose: comparing the help data with itself would accept any change to it.
    let expected: BTreeSet<(&str, &str)> = [
        ("analyze", &["validation_date", "hashes", "out_dir"][..]),
        (
            "create",
            &[
                "ca_folder",
                "runs_folder",
                "token_module",
                "new_ca_folder",
                "ca_id",
                "subject",
                "validity_days",
                "existing_key",
                "key_password",
                "password_again",
                "module",
                "token_serial",
                "pin",
                "confirm_root",
                "ca_cert_file",
                "key_id",
                "csr_file",
                "ca_secret",
                "p12_new_password",
                "serial",
                "next_update_days",
                "csr_out",
                "seed",
                "lab_out",
                "tls_sans",
            ][..],
        ),
        ("trust_lists", &["import_file"][..]),
    ]
    .iter()
    .flat_map(|(s, fields)| fields.iter().map(move |f| (*s, *f)))
    .collect();
    for lang in LANGS {
        let mut h = help::Help::new(CATALOG, SCREENS);
        h.set_lang(lang);
        let ui = &CATALOG(lang)["ui"];
        for s in SCREENS {
            for f in s.fields {
                let label = h.field_label(s.id, f.id);
                assert_eq!(
                    label.ends_with(help::REQUIRED_MARK),
                    expected.contains(&(s.id, f.id)),
                    "{}.{}",
                    s.id,
                    f.id
                );
            }
        }
        assert_eq!(
            h.field_label("analyze", "hashes"),
            format!("{}{}", ui["hashes"].as_str().unwrap(), help::REQUIRED_MARK)
        );
        assert_eq!(
            h.field_label("analyze", "examiner"),
            ui["examiner"].as_str().unwrap()
        );
    }
}

#[test]
fn the_panel_opens_and_escape_closes_it_recorded() {
    for tab in Tab::ALL {
        let mut a = HashInvApp::from_state(GuiState {
            tab,
            ..Default::default()
        });
        let ctx = egui::Context::default();
        let out = frame(&mut a, &ctx, vec![]);
        click_label(&mut a, &ctx, &out, "How to use");
        assert_eq!(a.help().shown_screen(), tab.name());
        frame(&mut a, &ctx, vec![]);
        assert!(a.help().is_open());
        frame(
            &mut a,
            &ctx,
            vec![egui::Event::Key {
                key: egui::Key::Escape,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Default::default(),
            }],
        );
        assert!(!a.help().is_open());
        let actions: Vec<&str> = a
            .state()
            .ui
            .actions
            .iter()
            .map(|(x, _)| x.as_str())
            .collect();
        assert!(actions.contains(&"ui_help_opened") && actions.contains(&"ui_help_closed"));
    }
}

fn guide_path(lang: &str) -> PathBuf {
    match lang {
        "en" => root().join("docs/quick-guide.md"),
        l => root().join(format!("docs/quick-guide.{l}.md")),
    }
}

#[test]
fn quick_guides_field_reference_is_generated_from_the_help_data() {
    let bless = std::env::var_os("RAKVOR_BLESS_DOCS").is_some();
    for lang in LANGS {
        let p = guide_path(lang);
        // A Windows checkout may hold CRLF copies: compare the text, not the line endings.
        let doc = std::fs::read_to_string(&p).unwrap().replace("\r\n", "\n");
        let block = help::markdown(CATALOG, SCREENS, lang);
        let want = help::replace_block(&doc, &block).unwrap_or_else(|| {
            panic!(
                "{}: no {} ... {} block",
                p.display(),
                help::BEGIN,
                help::END
            )
        });
        if bless {
            std::fs::write(&p, &want).unwrap();
        } else {
            assert!(
                doc == want,
                "{} is out of date: run RAKVOR_BLESS_DOCS=1 cargo test -p rv-certcheck-gui --test help",
                p.display()
            );
        }
    }
}

/// The panel's own controls are drawn in help.rs (not scanned by the docs test): the guides name them.
#[test]
fn quick_guides_name_the_help_button_and_close() {
    for lang in LANGS {
        let doc = std::fs::read_to_string(guide_path(lang)).unwrap();
        for k in ["open", "close", "guide_open"] {
            let label = CATALOG(lang)["help"]["panel"][k].as_str().unwrap();
            assert!(
                doc.contains(&format!("**{label}**")),
                "{lang} quick guide lacks **{label}**"
            );
        }
    }
}
