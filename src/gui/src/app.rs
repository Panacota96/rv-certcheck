//! The window. Drawing only: rules live in `state.rs` (and `state/*`), work lives in the core and the certificate
//! layer, on worker threads. Rakvor dark theme; interface language EN/ES/FR switchable at any time (texts from
//! i18n "ui"). Masked fields are drawn as password edits over `MaskedField::buffer`.

use crate::help::Help;
use crate::state::chain::{Badge, cert_fields};
use crate::state::create::{KeyForm, KeyMode, OpResult, PreparedOp, Wizard, profile_choices};
use crate::state::trust::anchor_spec;
use crate::state::{AtChoice, GuiState, MaskedField, Phase, RevFile, Tab, all_lines, one_line};
use eframe::egui;
use rv_certcheck_core::analyzer::Severity;
use rv_certcheck_core::certs::{IssueProfile, KeySpec, Purpose, REVOCATION_REASONS, TrustListKind};
use rv_certcheck_core::i18n::Catalog;
use rv_certcheck_core::{Event, HashAlgo, RunConfig, RunSummary, TOOL_VERSION};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

// Rakvor palette
const NIGHT: egui::Color32 = egui::Color32::from_rgb(0x0D, 0x11, 0x17);
const NIGHT2: egui::Color32 = egui::Color32::from_rgb(0x1A, 0x1F, 0x26);
const BLUE: egui::Color32 = egui::Color32::from_rgb(0x2A, 0x5C, 0xFF);
const VIOLET: egui::Color32 = egui::Color32::from_rgb(0x6B, 0x00, 0xFF);
const CYAN: egui::Color32 = egui::Color32::from_rgb(0x00, 0xE5, 0xFF);
const MIST: egui::Color32 = egui::Color32::from_rgb(0xE6, 0xE6, 0xE6);
const GREEN: egui::Color32 = egui::Color32::from_rgb(0x3F, 0xB9, 0x50);
const RED: egui::Color32 = egui::Color32::from_rgb(0xFF, 0x6B, 0x6B);
const AMBER: egui::Color32 = egui::Color32::from_rgb(0xFF, 0xB0, 0x40);
const UI_LANGS: [(&str, &str); 3] = [("en", "English"), ("es", "Español"), ("fr", "Français")];

enum Msg {
    Event(Event),
    Done(Result<RunSummary, String>),
}

pub struct HashInvApp {
    state: GuiState,
    rx: Option<Receiver<Msg>>,
    /// `RunFinished`, held back until the worker's result arrives: the window stays locked until then.
    final_event: Option<Event>,
    op_rx: Option<Receiver<OpResult>>,
    /// The thread of the last run. The process must not end before it: the core would leave the audit log open.
    worker: Option<JoinHandle<()>>,
    /// The same for the last Create / Trust-lists operation, which has an audit log of its own.
    op_worker: Option<JoinHandle<()>>,
    cancel: Arc<AtomicBool>,
    /// The user closed the window during a run or an operation: it goes away once the result has arrived.
    closing: bool,
    /// The run failed, or the core reported an error of the run itself (not of an item): it is only in the window.
    run_error: bool,
    /// Why the last Create / Trust-lists operation did not succeed.
    op_error: Option<String>,
    started: Option<Instant>,
    notice: Option<String>,
    /// The run just ended: bring its result or error into view once.
    reveal: bool,
    create_notice: Option<String>,
    trust_notice: Option<String>,
    themed: bool,
    help: Help,
    /// Case folder being typed; applied (and audited) when the field loses focus.
    case_entry: String,
}

/// Applies the Rakvor dark theme.
pub fn apply_theme(ctx: &egui::Context) {
    let mut v = egui::Visuals::dark();
    v.panel_fill = NIGHT;
    v.window_fill = NIGHT2;
    v.extreme_bg_color = NIGHT2; // text fields
    let line = egui::Stroke::new(1.0, egui::Color32::from_rgb(0x2B, 0x32, 0x40));
    v.widgets.inactive.bg_stroke = line;
    v.widgets.noninteractive.bg_stroke = line;
    v.faint_bg_color = egui::Color32::from_rgb(0x14, 0x19, 0x20);
    v.override_text_color = Some(MIST);
    v.selection.bg_fill = BLUE;
    v.hyperlink_color = CYAN;
    v.widgets.inactive.bg_fill = NIGHT2;
    v.widgets.inactive.weak_bg_fill = NIGHT2;
    v.widgets.hovered.bg_stroke = egui::Stroke::new(1.0, CYAN);
    // A focused checkbox is drawn with the "active" fill: keep it dark, so that only a tick reads as "on".
    v.widgets.active.bg_fill = NIGHT2;
    v.widgets.active.bg_stroke = egui::Stroke::new(2.0, CYAN);
    ctx.set_visuals(v);
}

/// A file or folder picker button (Windows); elsewhere nothing is drawn and paths are typed.
#[allow(unused_variables)]
fn browse(
    ui: &mut egui::Ui,
    folder: bool,
    draw: impl FnOnce(&mut egui::Ui) -> egui::Response,
) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        if draw(ui).clicked() {
            return if folder {
                rfd::FileDialog::new().pick_folder()
            } else {
                rfd::FileDialog::new().pick_file()
            };
        }
    }
    None
}

fn masked(ui: &mut egui::Ui, f: &mut MaskedField, width: f32) -> egui::Response {
    let out = egui::TextEdit::singleline(f.buffer())
        .password(true)
        .desired_width(width)
        .show(ui);
    // egui's undo history keeps copies of the text: a masked field has none.
    let mut st = out.state;
    st.clear_undoer();
    st.store(ui.ctx(), out.response.response.id);
    out.response.response
}

fn entry(ui: &mut egui::Ui, s: &mut String, hint: &str, width: f32) -> egui::Response {
    ui.add(
        egui::TextEdit::singleline(s)
            .hint_text(hint)
            .desired_width(width),
    )
}

fn section_title(ui: &mut egui::Ui, text: String) -> egui::Response {
    ui.add_space(6.0);
    ui.label(egui::RichText::new(text).color(CYAN).strong().size(15.0))
}

fn badge(ui: &mut egui::Ui, text: &str, color: egui::Color32) {
    egui::Frame::new()
        .fill(color.gamma_multiply(0.22))
        .stroke(egui::Stroke::new(1.0, color))
        .corner_radius(4.0)
        .inner_margin(egui::Margin::symmetric(5, 1))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).color(color).size(11.0).strong());
        });
}

fn status_color(status: &str) -> egui::Color32 {
    match status {
        "problem" => RED,
        "attention" => AMBER,
        _ => GREEN,
    }
}

fn open_path(p: &Path) {
    #[cfg(windows)]
    let _ = std::process::Command::new("explorer").arg(p).spawn();
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(p).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = std::process::Command::new("xdg-open").arg(p).spawn();
}

fn key_type_combo(ui: &mut egui::Ui, id: &str, k: &mut KeySpec) -> egui::Response {
    egui::ComboBox::from_id_salt(id)
        .selected_text(k.name())
        .show_ui(ui, |ui| {
            for s in KeySpec::ALL {
                ui.selectable_value(k, s, s.name());
            }
        })
        .response
}

impl HashInvApp {
    pub fn new() -> Self {
        Self::from_state(GuiState::default())
    }

    /// The window over a prepared state (the screenshot example uses it).
    pub fn from_state(state: GuiState) -> Self {
        HashInvApp {
            state,
            rx: None,
            final_event: None,
            op_rx: None,
            worker: None,
            op_worker: None,
            cancel: Arc::new(AtomicBool::new(false)),
            closing: false,
            run_error: false,
            op_error: None,
            started: None,
            notice: None,
            reveal: false,
            create_notice: None,
            trust_notice: None,
            themed: false,
            help: Help::new(
                |lang| rv_certcheck_core::i18n::catalog(lang).root(),
                crate::help_fields::SCREENS,
            ),
            case_entry: String::new(),
        }
    }

    pub fn state(&self) -> &GuiState {
        &self.state
    }

    /// Starts with evidence already selected (paths given to the executable).
    pub fn with_inputs(paths: impl IntoIterator<Item = PathBuf>) -> Self {
        let mut app = Self::new();
        for p in paths {
            app.state.add_input(p);
        }
        app
    }

    /// Starts from the executable's arguments: input paths plus `--case-dir DIR` (RV Hub).
    pub fn from_launch(args: crate::launch::LaunchArgs) -> Self {
        let mut app = Self::with_inputs(args.inputs);
        if let Some(dir) = args.case_dir {
            app.state.set_case_dir_from_launcher(&dir);
            app.case_entry = dir.display().to_string();
        }
        for n in &args.notes {
            app.state.note_launch_problem(n);
        }
        if !args.notes.is_empty() {
            app.notice = Some(args.notes.join("\n"));
        }
        app
    }

    /// Applies the case folder field. A notice about the previous case goes with it.
    fn change_case(&mut self) {
        let before = self.state.case_dir.clone();
        self.state.set_case_dir(&self.case_entry.clone());
        if self.state.case_dir != before {
            self.notice = None;
        }
    }

    fn start(&mut self, ctx: &egui::Context) {
        self.change_case();
        let cfg: RunConfig = match self
            .state
            .missing_inputs()
            .and_then(|()| self.state.to_config())
        {
            Ok(c) => c,
            Err(e) => {
                self.notice = Some(e);
                self.reveal = true;
                self.state.start_refused();
                return;
            }
        };
        self.notice = None;
        self.state.start();
        self.cancel.store(false, Ordering::SeqCst);
        self.run_error = false;
        self.started = Some(Instant::now());
        let (tx, rx) = channel();
        self.rx = Some(rx);
        let cancel = self.cancel.clone();
        let repaint = ctx.clone();
        self.worker = Some(std::thread::spawn(move || {
            let tx2 = tx.clone();
            let r2 = repaint.clone();
            let mut sink = move |e: &Event| {
                let _ = tx2.send(Msg::Event(e.clone()));
                r2.request_repaint();
            };
            // The configuration (and the passwords in it) is dropped, zeroized, when the run returns.
            let result = rv_certcheck_core::run(&cfg, &mut sink, &cancel);
            drop(cfg);
            let _ = tx.send(Msg::Done(result));
            repaint.request_repaint();
        }));
    }

    /// Closing the window during a run cancels it, and the window stays until the result has arrived, so the core
    /// ends the audit log. That can take a while (partial reports, a timestamp request of up to 15 s, the case
    /// lock), so the window keeps drawing instead of blocking. A failure is shown instead of closing; the next close
    /// goes through. A Create / Trust-lists operation cannot be cancelled: the window waits until it ends.
    fn handle_close(&mut self, ctx: &egui::Context) {
        if (self.rx.is_some() || self.op_rx.is_some())
            && ctx.input(|i| i.viewport().close_requested())
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.cancel.store(true, Ordering::SeqCst);
            if !self.closing {
                // An error from before was already on screen: it does not hold the window.
                self.run_error &= self.rx.is_some();
                self.op_error = None;
            }
            self.closing = true;
            let notice = Some(self.state.tr("closing"));
            self.notice = notice.clone();
            self.create_notice = notice.clone();
            self.trust_notice = notice;
        }
        if !self.closing {
            return;
        }
        self.drain();
        if self.rx.is_some() || self.op_rx.is_some() {
            ctx.request_repaint_after(Duration::from_millis(100));
            return;
        }
        self.closing = false;
        self.notice = None;
        self.create_notice = self.op_error.clone();
        self.trust_notice = self.op_error.clone();
        if self.run_error {
            self.state.tab = Tab::Analyze;
        }
        if self.run_error || self.op_error.is_some() {
            // It may have been closed from the taskbar while minimized.
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        } else {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    /// Runs a Create / Trust-lists operation on a worker thread.
    fn spawn_op(&mut self, ctx: &egui::Context, op: Result<PreparedOp, String>, trust: bool) {
        let op = match op {
            Ok(op) => op,
            Err(e) => {
                if trust {
                    self.trust_notice = Some(e);
                } else {
                    self.create_notice = Some(e);
                }
                return;
            }
        };
        self.create_notice = None;
        self.trust_notice = None;
        self.op_error = None;
        self.state.create.busy = true;
        let (tx, rx) = channel();
        self.op_rx = Some(rx);
        let repaint = ctx.clone();
        self.op_worker = Some(std::thread::spawn(move || {
            let r = crate::state::create::execute(op);
            let _ = tx.send(r);
            repaint.request_repaint();
        }));
    }

    fn drain(&mut self) {
        use std::sync::mpsc::TryRecvError::{Disconnected, Empty};
        let catalog = self.state.catalog();
        match self.op_rx.as_ref().map(Receiver::try_recv) {
            Some(Ok(r)) => {
                // A refused verification has no `error`: its summary tells it.
                self.op_error = (!r.outcome.ok).then(|| {
                    let o = &r.outcome;
                    o.error.clone().unwrap_or_else(|| o.summary.join("\n"))
                });
                self.state.create_finish(r);
                self.op_rx = None;
            }
            Some(Err(Disconnected)) => {
                let error = catalog.label("worker_interrupted");
                self.state.create.verify = None;
                self.state.create_finish(OpResult {
                    outcome: rv_certcheck_core::creation::CreationOutcome {
                        exit_code: 1,
                        error: Some(error.clone()),
                        ..Default::default()
                    },
                    ..Default::default()
                });
                self.op_error = Some(error.clone());
                self.create_notice = Some(error.clone());
                self.trust_notice = Some(error);
                self.op_rx = None;
            }
            _ => {}
        }
        let Some(rx) = &self.rx else { return };
        loop {
            match rx.try_recv() {
                Ok(Msg::Event(e @ Event::RunFinished { .. })) => self.final_event = Some(e),
                Ok(Msg::Event(e)) => {
                    self.run_error |= matches!(&e, Event::Error { path: None, .. });
                    self.state.apply(&e)
                }
                Ok(Msg::Done(result)) => {
                    if let Some(e) = self.final_event.take() {
                        self.state.apply(&e);
                    }
                    if let Err(e) = result {
                        self.run_error = true;
                        self.state.fail(e);
                    }
                    break;
                }
                Err(Empty) => return,
                Err(Disconnected) => {
                    if let Some(e) = self.final_event.take() {
                        self.state.apply(&e);
                    }
                    self.run_error = true;
                    self.state.fail(catalog.label("worker_interrupted"));
                    break;
                }
            }
        }
        self.rx = None;
        self.started = None;
        self.reveal = true;
        // Files can be dropped again: the refusal no longer applies.
        if self.notice.as_ref().is_some_and(|n| {
            ["en", "es", "fr"]
                .iter()
                .any(|l| *n == rv_certcheck_core::i18n::catalog(l).ui("drop_ignored_running"))
        }) {
            self.notice = None;
        }
    }

    fn header(&mut self, ui: &mut egui::Ui) {
        self.brand_header(ui);
        Self::update_banner(ui, &self.state.ui_lang);
    }

    /// The start-up release check (rv_certcheck_core::update): a line with the release page when a newer release is
    /// published; nothing while it runs, when it is turned off or when it could not be made.
    fn update_banner(ui: &mut egui::Ui, lang: &str) {
        use rv_certcheck_core::update;
        match update::gui_check() {
            Some(None) => ui
                .ctx()
                .request_repaint_after(std::time::Duration::from_millis(500)),
            Some(Some(c)) => {
                if let (Some(text), update::Check::Available { url, .. }) =
                    (update::banner(&c, "RV CertCheck", lang), &c)
                {
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.colored_label(egui::Color32::from_rgb(0xF5, 0xB0, 0x41), text);
                        ui.hyperlink_to(url.as_str(), url.as_str());
                    });
                }
            }
            None => {}
        }
    }

    fn brand_header(&mut self, ui: &mut egui::Ui) {
        let c = self.state.catalog();
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(egui::vec2(38.0, 38.0), egui::Sense::hover());
            ui.painter().rect(
                rect,
                8.0,
                NIGHT2,
                egui::Stroke::new(2.0, BLUE),
                egui::StrokeKind::Inside,
            );
            ui.painter().text(
                rect.center() - egui::vec2(0.0, 3.0),
                egui::Align2::CENTER_CENTER,
                "RV",
                egui::FontId::proportional(16.0),
                MIST,
            );
            ui.painter().line_segment(
                [
                    rect.center() + egui::vec2(-8.0, 10.0),
                    rect.center() + egui::vec2(8.0, 10.0),
                ],
                egui::Stroke::new(2.0, CYAN),
            );
            ui.vertical(|ui| {
                ui.label(
                    egui::RichText::new("R A K V O R  ·  RV CertCheck")
                        .strong()
                        .size(16.0),
                );
                let desc = c.brand()["descriptor"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
                ui.label(egui::RichText::new(desc).color(CYAN).size(10.0));
            });
            ui.add_space(24.0);
            let busy = self.state.is_running() || self.state.create.busy;
            for t in Tab::ALL {
                let txt = egui::RichText::new(c.ui(t.key())).size(15.0).strong();
                if ui
                    .add_enabled(
                        !busy || self.state.tab == t,
                        egui::Button::selectable(self.state.tab == t, txt),
                    )
                    .clicked()
                {
                    self.state.set_tab(t);
                }
            }
            self.help.how_to_use(ui, self.state.tab.name());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let current = UI_LANGS
                    .iter()
                    .find(|(k, _)| *k == self.state.ui_lang)
                    .map(|(_, v)| *v)
                    .unwrap_or("English");
                let mut chosen = None;
                self.help.field_tip(
                    egui::ComboBox::from_id_salt("ui-lang")
                        .selected_text(current)
                        .show_ui(ui, |ui| {
                            for (k, v) in UI_LANGS {
                                if ui.selectable_label(self.state.ui_lang == k, v).clicked() {
                                    chosen = Some(k);
                                }
                            }
                        })
                        .response,
                    "analyze",
                    "ui_lang",
                );
                if let Some(k) = chosen {
                    self.state.set_ui_lang(k);
                    self.help.set_lang(&self.state.ui_lang);
                }
                ui.label(self.help.field_label("analyze", "ui_lang"));
                ui.weak(format!("v{}", TOOL_VERSION));
            });
        });
        ui.weak(c.ui("audit_note"));
        let (r, _) =
            ui.allocate_exact_size(egui::vec2(ui.available_width(), 3.0), egui::Sense::hover());
        let third = r.width() / 3.0;
        for (i, col) in [BLUE, VIOLET, CYAN].iter().enumerate() {
            ui.painter().rect_filled(
                egui::Rect::from_min_size(
                    r.min + egui::vec2(third * i as f32, 0.0),
                    egui::vec2(third, 3.0),
                ),
                0.0,
                *col,
            );
        }
    }

    // ---------------------------------------------------------------------------------------------------------
    // Analyze tab
    // ---------------------------------------------------------------------------------------------------------

    fn evidence_section(&mut self, ui: &mut egui::Ui) {
        let c = self.state.catalog();
        let t = |k: &str| c.ui(k);
        section_title(ui, t("evidence"));
        ui.label(t("evidence_help"));
        ui.horizontal(|ui| {
            #[cfg(windows)]
            {
                if self
                    .help
                    .field_tip(ui.button(t("add_files")), "analyze", "add_files")
                    .clicked()
                    && let Some(files) = rfd::FileDialog::new().pick_files()
                {
                    for f in files {
                        self.state.add_input(f);
                    }
                }
                if let Some(d) = browse(ui, true, |ui| {
                    self.help
                        .field_tip(ui.button(t("add_folder")), "analyze", "add_folder")
                }) {
                    self.state.add_input(d);
                }
            }
            let r = self.help.field_tip(
                entry(
                    ui,
                    &mut self.state.path_entry,
                    &self.help.field_label("analyze", "evidence_path"),
                    280.0,
                ),
                "analyze",
                "evidence_path",
            );
            let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if self
                .help
                .field_tip(ui.button(t("add_path")), "analyze", "add_path")
                .clicked()
                || enter
            {
                self.state.add_typed_path();
            }
        });
        let dropped: Vec<PathBuf> = ui.ctx().input(|i| {
            i.raw
                .dropped_files
                .iter()
                .map(|f| f.path().to_path_buf())
                .filter(|p| !p.as_os_str().is_empty())
                .collect()
        });
        for p in dropped {
            if !self.state.add_input(p) {
                self.notice = Some(self.state.catalog().ui("drop_ignored_running"));
                break;
            }
        }
        let mut remove = None;
        egui::ScrollArea::vertical()
            .max_height(80.0)
            .id_salt("inputs")
            .show(ui, |ui| {
                if self.state.inputs.is_empty() {
                    ui.weak(t("no_evidence"));
                }
                for (i, p) in self.state.inputs.iter().enumerate() {
                    ui.horizontal(|ui| {
                        if self
                            .help
                            .field_tip(ui.small_button("x"), "analyze", "remove_input")
                            .clicked()
                        {
                            remove = Some(i);
                        }
                        ui.monospace(p.display().to_string());
                    });
                }
            });
        if let Some(i) = remove {
            self.state.remove_input(i);
        }
        let mut rec = self.state.recursive;
        if self
            .help
            .field_tip(
                ui.checkbox(&mut rec, t("subfolders")),
                "analyze",
                "subfolders",
            )
            .changed()
        {
            self.state.set_recursive(rec);
        }
        ui.horizontal(|ui| {
            ui.label(self.help.field_label("analyze", "case_dir"));
            let r = self.help.field_tip(
                entry(ui, &mut self.case_entry, &t("case_dir_hint"), 260.0),
                "analyze",
                "case_dir",
            );
            if r.lost_focus() {
                self.change_case();
            }
            if let Some(d) = browse(ui, true, |ui| {
                self.help
                    .field_tip(ui.button(t("browse")), "analyze", "browse_case_dir")
            }) {
                self.case_entry = d.display().to_string();
                self.change_case();
            }
        });
    }

    fn file_list(
        ui: &mut egui::Ui,
        id: &str,
        files: &[PathBuf],
        draw_remove: impl Fn(&mut egui::Ui) -> egui::Response,
    ) -> Option<usize> {
        let mut remove = None;
        ui.push_id(id, |ui| {
            for (i, p) in files.iter().enumerate() {
                ui.horizontal(|ui| {
                    if draw_remove(ui).clicked() {
                        remove = Some(i);
                    }
                    ui.monospace(p.display().to_string());
                });
            }
        });
        remove
    }

    fn options_section(&mut self, ui: &mut egui::Ui) {
        let c = self.state.catalog();
        let t = |k: &str| c.ui(k);
        section_title(ui, t("cert_options"));
        // Anchors
        ui.label(egui::RichText::new(t("anchors")).strong());
        ui.horizontal_wrapped(|ui| {
            let mut on = self.state.analysis.anchor_rakvor;
            if self
                .help
                .field_tip(
                    ui.checkbox(&mut on, t("anchor_rakvor")),
                    "analyze",
                    "anchor_rakvor",
                )
                .changed()
            {
                self.state.set_anchor_builtin("rakvor", on);
            }
            let mut on = self.state.analysis.anchor_system;
            if self
                .help
                .field_tip(
                    ui.checkbox(&mut on, t("anchor_system")),
                    "analyze",
                    "anchor_system",
                )
                .changed()
            {
                self.state.set_anchor_builtin("system", on);
            }
        });
        ui.horizontal(|ui| {
            let r = self.help.field_tip(
                entry(
                    ui,
                    &mut self.state.anchor_entry,
                    &self.help.field_label("analyze", "anchor_file"),
                    280.0,
                ),
                "analyze",
                "anchor_file",
            );
            let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if self
                .help
                .field_tip(ui.button(t("add_path")), "analyze", "add_anchor")
                .clicked()
                || enter
            {
                self.state.add_anchor_file(None);
            }
            if let Some(p) = browse(ui, false, |ui| {
                self.help
                    .field_tip(ui.button(t("browse")), "analyze", "browse_anchor_file")
            }) {
                self.state.add_anchor_file(Some(p));
            }
        });
        if let Some(i) = Self::file_list(ui, "anchors", &self.state.analysis.anchor_files, |ui| {
            self.help
                .field_tip(ui.small_button("x"), "analyze", "remove_anchor_file")
        }) {
            self.state.remove_anchor_file(i);
        }
        let lists = self.state.analysis.anchor_lists.clone();
        for l in &lists {
            ui.horizontal(|ui| {
                if self
                    .help
                    .field_tip(ui.small_button("x"), "analyze", "remove_anchor_list")
                    .clicked()
                {
                    self.state.set_anchor_list(l, false);
                }
                ui.monospace(l);
            });
        }
        if !self.state.trust.snapshots.is_empty() {
            let mut chosen = None;
            self.help.field_tip(
                egui::ComboBox::from_id_salt("anchor-tl")
                    .selected_text(self.help.field_label("analyze", "anchor_tl"))
                    .show_ui(ui, |ui| {
                        for s in &self.state.trust.snapshots {
                            let spec = anchor_spec(s);
                            if ui.selectable_label(lists.contains(&spec), &spec).clicked() {
                                chosen = Some(spec);
                            }
                        }
                    })
                    .response,
                "analyze",
                "anchor_tl",
            );
            if let Some(s) = chosen {
                self.state.set_anchor_list(&s, true);
            }
        } else {
            ui.weak(t("anchor_tl_none"));
        }
        if self
            .state
            .validation_options()
            .is_ok_and(|v| v.anchors.is_empty())
        {
            ui.colored_label(AMBER, t("no_anchor_warning"));
        }
        ui.add_space(4.0);
        egui::Grid::new("opt-grid")
            .num_columns(2)
            .spacing([10.0, 6.0])
            .show(ui, |ui| {
                ui.label(t("at"));
                ui.horizontal(|ui| {
                    let mut at = self.state.analysis.at;
                    let mut date = self.state.analysis.at_date.clone();
                    self.help.field_tip(
                        ui.radio_value(&mut at, AtChoice::Now, t("at_now")),
                        "analyze",
                        "at_now",
                    );
                    self.help.field_tip(
                        ui.radio_value(&mut at, AtChoice::Date, t("at_date")),
                        "analyze",
                        "at_date",
                    );
                    self.help.field_tip(
                        ui.radio_value(&mut at, AtChoice::SigningTime, t("at_signing")),
                        "analyze",
                        "at_signing",
                    );
                    let r = self.help.field_tip(
                        ui.add_enabled(
                            at == AtChoice::Date,
                            egui::TextEdit::singleline(&mut date)
                                .hint_text(self.help.field_label("analyze", "validation_date"))
                                .desired_width(150.0),
                        ),
                        "analyze",
                        "validation_date",
                    );
                    if at != self.state.analysis.at || r.lost_focus() {
                        self.state.set_at(at, &date);
                    } else {
                        self.state.analysis.at_date = date;
                    }
                });
                ui.end_row();
                ui.label(self.help.field_label("analyze", "purpose"));
                let mut p = self.state.analysis.purpose;
                self.help.field_tip(
                    egui::ComboBox::from_id_salt("purpose")
                        .selected_text(p.name())
                        .show_ui(ui, |ui| {
                            for x in Purpose::ALL {
                                ui.selectable_value(&mut p, x, x.name());
                            }
                        })
                        .response,
                    "analyze",
                    "purpose",
                );
                if p != self.state.analysis.purpose {
                    self.state.set_purpose(p);
                }
                ui.end_row();
                for (kind, key) in [(RevFile::Crl, "crl"), (RevFile::Ocsp, "ocsp")] {
                    let is_crl = kind == RevFile::Crl;
                    let label = if is_crl {
                        self.help.field_label("analyze", "crl_files")
                    } else {
                        self.help.field_label("analyze", "ocsp_files")
                    };
                    let tip = |r| {
                        if is_crl {
                            self.help.field_tip(r, "analyze", "crl_files")
                        } else {
                            self.help.field_tip(r, "analyze", "ocsp_files")
                        }
                    };
                    ui.label(label);
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            let buf = if is_crl {
                                &mut self.state.crl_entry
                            } else {
                                &mut self.state.ocsp_entry
                            };
                            let r = tip(entry(ui, buf, &t("path_hint_short"), 220.0));
                            let enter =
                                r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                            let add = {
                                let r = ui.button(t("add_path"));
                                if is_crl {
                                    self.help.field_tip(r, "analyze", "add_crl")
                                } else {
                                    self.help.field_tip(r, "analyze", "add_ocsp")
                                }
                            }
                            .clicked();
                            if add || enter {
                                self.state.add_revocation_file(kind, None);
                            }
                            if let Some(p) = browse(ui, false, |ui| {
                                let r = ui.button(t("browse"));
                                if is_crl {
                                    self.help.field_tip(r, "analyze", "browse_crl")
                                } else {
                                    self.help.field_tip(r, "analyze", "browse_ocsp")
                                }
                            }) {
                                self.state.add_revocation_file(kind, Some(p));
                            }
                        });
                        let files = if is_crl {
                            &self.state.analysis.crl_files
                        } else {
                            &self.state.analysis.ocsp_files
                        };
                        if let Some(i) = Self::file_list(ui, key, files, |ui| {
                            if is_crl {
                                self.help
                                    .field_tip(ui.small_button("x"), "analyze", "remove_crl")
                            } else {
                                self.help
                                    .field_tip(ui.small_button("x"), "analyze", "remove_ocsp")
                            }
                        }) {
                            self.state.remove_revocation_file(kind, i);
                        }
                    });
                    ui.end_row();
                }
                ui.label(t("online"));
                ui.vertical(|ui| {
                    let mut on = self.state.analysis.online;
                    if self
                        .help
                        .field_tip(
                            ui.checkbox(&mut on, t("online_box")),
                            "analyze",
                            "online_box",
                        )
                        .changed()
                    {
                        self.state.set_online(on);
                    }
                    if on {
                        ui.colored_label(AMBER, t("online_warning"));
                    }
                });
                ui.end_row();
                ui.label(self.help.field_label("analyze", "p12_password"));
                ui.vertical(|ui| {
                    self.help.field_tip(
                        masked(ui, &mut self.state.p12_password, 220.0),
                        "analyze",
                        "p12_password",
                    );
                    ui.weak(t("p12_password_note"));
                });
                ui.end_row();
            });
    }

    fn hashing_section(&mut self, ui: &mut egui::Ui) {
        let c = self.state.catalog();
        self.help.field_tip(
            section_title(ui, self.help.field_label("analyze", "hashes")),
            "analyze",
            "hashes",
        );
        ui.horizontal_wrapped(|ui| {
            for a in HashAlgo::ALL {
                let mut on = self.state.selected.contains(&a);
                let can = self.state.can_toggle(a);
                let r = ui.add_enabled(can, egui::Checkbox::new(&mut on, a.name()));
                let r = match a {
                    HashAlgo::Md5 => self.help.field_tip(r, "analyze", "md5"),
                    HashAlgo::Sha1 => self.help.field_tip(r, "analyze", "sha1"),
                    HashAlgo::Sha256 => self.help.field_tip(r, "analyze", "sha256"),
                    HashAlgo::Sha512 => self.help.field_tip(r, "analyze", "sha512"),
                    HashAlgo::Sha3_256 => self.help.field_tip(r, "analyze", "sha3_256"),
                    HashAlgo::Blake3 => self.help.field_tip(r, "analyze", "blake3"),
                };
                let r = if can {
                    r
                } else if self.state.selected.contains(&a) {
                    r.on_disabled_hover_text(c.ui("hash_tip_one"))
                } else {
                    r.on_disabled_hover_text(c.ui("hash_tip_two"))
                };
                if r.changed()
                    && let Err(e) = self.state.toggle_algo(a)
                {
                    self.notice = Some(e);
                }
            }
        });
    }

    fn report_section(&mut self, ui: &mut egui::Ui) {
        let c = self.state.catalog();
        let t = |k: &str| c.ui(k);
        section_title(ui, t("reports"));
        egui::Grid::new("report-grid")
            .num_columns(2)
            .spacing([10.0, 6.0])
            .show(ui, |ui| {
                ui.label(self.help.field_label("analyze", "report_lang"));
                let choices = [
                    ("en", "English".to_string()),
                    ("es", "Español".to_string()),
                    ("fr", "Français".to_string()),
                    ("all", t("lang_all")),
                ];
                let current = choices
                    .iter()
                    .find(|(k, _)| *k == self.state.lang)
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default();
                let mut chosen = None;
                self.help.field_tip(
                    egui::ComboBox::from_id_salt("lang")
                        .selected_text(current)
                        .show_ui(ui, |ui| {
                            for (k, v) in &choices {
                                if ui.selectable_label(self.state.lang == *k, v).clicked() {
                                    chosen = Some(*k);
                                }
                            }
                        })
                        .response,
                    "analyze",
                    "report_lang",
                );
                if let Some(k) = chosen {
                    self.state.set_lang(k);
                }
                ui.end_row();
                ui.label(self.help.field_label("analyze", "out_dir"));
                ui.horizontal(|ui| {
                    if self.state.out_locked() {
                        let mut shown = self.state.out_dir_display();
                        self.help
                            .field_tip(
                                ui.add_enabled(
                                    false,
                                    egui::TextEdit::singleline(&mut shown).desired_width(260.0),
                                ),
                                "analyze",
                                "out_dir",
                            )
                            .on_disabled_hover_text(t("out_from_case"));
                    } else {
                        self.help.field_tip(
                            ui.add(
                                egui::TextEdit::singleline(&mut self.state.out_dir)
                                    .desired_width(260.0),
                            ),
                            "analyze",
                            "out_dir",
                        );
                        if let Some(d) = browse(ui, true, |ui| {
                            self.help
                                .field_tip(ui.button(t("browse")), "analyze", "browse_out_dir")
                        }) {
                            self.state.out_dir = d.display().to_string();
                        }
                    }
                });
                ui.end_row();
                ui.label(self.help.field_label("analyze", "examiner"));
                self.help.field_tip(
                    ui.add(egui::TextEdit::singleline(&mut self.state.actor).desired_width(260.0)),
                    "analyze",
                    "examiner",
                );
                ui.end_row();
                ui.label(self.help.field_label("analyze", "case_id"));
                self.help.field_tip(
                    entry(ui, &mut self.state.case_id, &t("case_hint"), 260.0),
                    "analyze",
                    "case_id",
                );
                ui.end_row();
            });
    }

    fn trust_section(&mut self, ui: &mut egui::Ui) {
        let c = self.state.catalog();
        let t = |k: &str| c.ui(k);
        section_title(ui, t("trust"));
        egui::Grid::new("trust-grid")
            .num_columns(2)
            .spacing([10.0, 6.0])
            .show(ui, |ui| {
                ui.label(self.help.field_label("analyze", "jurisdiction"));
                let (co, fr) = (t("jur_co"), t("jur_fr"));
                let mut chosen = None;
                self.help.field_tip(
                    egui::ComboBox::from_id_salt("jur")
                        .selected_text(if self.state.jurisdiction == "fr" {
                            fr.clone()
                        } else {
                            co.clone()
                        })
                        .show_ui(ui, |ui| {
                            if ui
                                .selectable_label(self.state.jurisdiction == "co", &co)
                                .clicked()
                            {
                                chosen = Some("co");
                            }
                            if ui
                                .selectable_label(self.state.jurisdiction == "fr", &fr)
                                .clicked()
                            {
                                chosen = Some("fr");
                            }
                        })
                        .response,
                    "analyze",
                    "jurisdiction",
                );
                if let Some(j) = chosen {
                    self.state.set_jurisdiction(j);
                }
                ui.end_row();
                let mut on = self.state.timestamp;
                let mut url = self.state.tsa_url.clone();
                ui.label(t("tsa"));
                let cb =
                    self.help
                        .field_tip(ui.checkbox(&mut on, t("tsa_request")), "analyze", "tsa");
                ui.end_row();
                ui.label(self.help.field_label("analyze", "tsa_url"));
                ui.horizontal(|ui| {
                    let te = self.help.field_tip(
                        ui.add_enabled(
                            on,
                            egui::TextEdit::singleline(&mut url)
                                .hint_text(self.help.field_label("analyze", "tsa_url"))
                                .desired_width(240.0),
                        ),
                        "analyze",
                        "tsa_url",
                    );
                    if cb.changed() || te.lost_focus() {
                        self.state.set_timestamp(on, &url);
                    } else {
                        self.state.tsa_url = url;
                    }
                });
                ui.end_row();
                ui.label(self.help.field_label("analyze", "sign_cert"));
                ui.horizontal(|ui| {
                    let mut path = self.state.sign_cert.clone();
                    let r = self.help.field_tip(
                        ui.add(egui::TextEdit::singleline(&mut path).desired_width(240.0)),
                        "analyze",
                        "sign_cert",
                    );
                    if r.lost_focus() || r.changed() {
                        self.state.set_sign_cert(&path);
                    }
                    if let Some(f) = browse(ui, false, |ui| {
                        self.help
                            .field_tip(ui.button(t("browse")), "analyze", "browse_sign_cert")
                    }) {
                        self.state.set_sign_cert(&f.display().to_string());
                    }
                });
                ui.end_row();
                ui.label(self.help.field_label("analyze", "sign_pass"));
                self.help.field_tip(
                    masked(ui, &mut self.state.sign_password, 240.0),
                    "analyze",
                    "sign_pass",
                );
                ui.end_row();
            });
    }

    fn run_section(&mut self, ui: &mut egui::Ui) {
        let c = self.state.catalog();
        let t = |k: &str| c.ui(k);
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if self.state.is_running() {
                if self
                    .help
                    .field_tip(ui.button(t("cancel")), "analyze", "cancel")
                    .clicked()
                {
                    self.cancel.store(true, Ordering::SeqCst);
                    self.notice = Some(t("cancelling"));
                }
            } else {
                let start = egui::Button::new(
                    egui::RichText::new(t("start"))
                        .strong()
                        .color(egui::Color32::WHITE),
                )
                .fill(BLUE);
                if self
                    .help
                    .field_tip(
                        ui.add_enabled(self.state.can_start(), start),
                        "analyze",
                        "start",
                    )
                    .clicked()
                {
                    let ctx = ui.ctx().clone();
                    self.start(&ctx);
                }
            }
            if self.notice.is_none()
                && let Some(hint) = self.state.start_hint()
            {
                ui.weak(hint);
            }
        });
        // A refusal comes first: it must not scroll out of view above an older result.
        let result_top = ui.cursor().min;
        if let Some(n) = &self.notice {
            ui.colored_label(AMBER, n);
        }
        if self.state.result_is_outdated() {
            ui.colored_label(AMBER, self.state.tr("result_outdated"));
        }
        ui.add_space(4.0);
        ui.add(
            egui::ProgressBar::new(self.state.fraction())
                .text(self.state.progress_text())
                .fill(BLUE)
                .animate(self.state.is_running()),
        );
        let live = self.started.map(|s| s.elapsed().as_millis() as u64);
        ui.label(self.state.timing_text(live));
        if !self.state.current_item.is_empty() {
            ui.weak(format!("{}: {}", t("now"), self.state.current_item));
        }
        match &self.state.phase {
            Phase::Failed(e) => {
                ui.colored_label(RED, format!("{}: {}", t("failed"), e));
            }
            Phase::Finished | Phase::Cancelled => {
                if let Some(o) = self.state.outcome.clone() {
                    let title = if self.state.phase == Phase::Cancelled {
                        t("cancelled")
                    } else {
                        t("done")
                    };
                    ui.label(egui::RichText::new(title).color(CYAN).strong());
                    ui.label(format!(
                        "{} {} \u{00B7} {} {} \u{00B7} {}: {}",
                        o.items,
                        t("files"),
                        o.errors,
                        t("errors"),
                        t("findings"),
                        self.state.severity_text(&o)
                    ));
                    for (severity, line, path) in self.state.notable_lines() {
                        let color = if severity == Severity::High {
                            RED
                        } else {
                            AMBER
                        };
                        ui.colored_label(color, line).on_hover_text(path);
                    }
                    if let Some(hidden) = self.state.hidden_text() {
                        ui.colored_label(AMBER, hidden);
                    }
                    ui.label(format!(
                        "{}: {}",
                        self.state.tr("tsa"),
                        self.state.tr(match self.state.run_timestamp.as_str() {
                            "ok" => "ts_ok",
                            "off" => "ts_off",
                            _ => "ts_pending",
                        })
                    ));
                    ui.label(format!(
                        "{}: {}",
                        self.state.tr("log_folder"),
                        absolute(&o.log_dir)
                    ));
                    let lines = self.state.evidence_lines();
                    if !lines.is_empty() {
                        self.help.field_tip(
                            egui::CollapsingHeader::new(format!(
                                "{} ({})",
                                self.help.field_label("analyze", "evidence_ids"),
                                lines.len()
                            ))
                            .show(ui, |ui| {
                                for l in &lines {
                                    ui.monospace(l);
                                }
                            })
                            .header_response,
                            "analyze",
                            "evidence_ids",
                        );
                    }
                    ui.horizontal(|ui| {
                        if self
                            .help
                            .field_tip(ui.button(t("open_report")), "analyze", "open_report")
                            .clicked()
                        {
                            open_path(&o.report);
                        }
                        if self
                            .help
                            .field_tip(ui.button(t("open_logs")), "analyze", "open_logs")
                            .clicked()
                        {
                            open_path(&o.log_dir);
                        }
                    });
                }
            }
            _ => {}
        }
        if !self.state.warnings.is_empty() {
            self.help.field_tip(
                egui::CollapsingHeader::new(format!(
                    "{} ({})",
                    self.help.field_label("analyze", "warnings"),
                    self.state.warnings.len()
                ))
                .default_open(true)
                .show(ui, |ui| {
                    for w in &self.state.warnings {
                        ui.label(one_line(w));
                    }
                })
                .header_response,
                "analyze",
                "warnings",
            );
        }
        if self.reveal && !self.state.is_running() {
            // The start of the result, not its end: a long list of findings must not push the title out.
            let r = egui::Rect::from_min_max(result_top, ui.cursor().min);
            ui.scroll_to_rect(r, Some(egui::Align::Min));
            self.reveal = false;
            ui.ctx().request_repaint();
        }
    }

    fn results_table(&mut self, ui: &mut egui::Ui) {
        let c = self.state.catalog();
        let t = |k: &str| c.ui(k);
        section_title(ui, format!("{} ({})", t("results"), self.state.rows.len()));
        if self.state.rows.is_empty() {
            ui.weak(t("results_empty"));
            return;
        }
        let selected = self.state.item.as_ref().map(|v| v.row);
        let mut clicked = None;
        egui::ScrollArea::vertical()
            .max_height(230.0)
            .id_salt("results")
            .show(ui, |ui| {
                egui::Grid::new("results-grid")
                    .striped(true)
                    .num_columns(5)
                    .spacing([12.0, 4.0])
                    .show(ui, |ui| {
                        for h in [
                            "col_index",
                            "col_item",
                            "col_kind",
                            "col_status",
                            "col_findings",
                        ] {
                            let label = if h == "col_item" {
                                self.help.field_label("analyze", "result_row")
                            } else {
                                t(h)
                            };
                            ui.label(egui::RichText::new(label).strong().color(CYAN));
                        }
                        ui.end_row();
                        for (i, r) in self.state.rows.iter().enumerate() {
                            ui.monospace(format!("{:05}", r.index));
                            if self
                                .help
                                .field_tip(
                                    ui.selectable_label(selected == Some(i), one_line(&r.name)),
                                    "analyze",
                                    "result_row",
                                )
                                .clicked()
                            {
                                clicked = Some(i);
                            }
                            ui.label(&r.kind);
                            badge(
                                ui,
                                &t(&format!("status_{}", r.status)),
                                status_color(&r.status),
                            );
                            ui.label(egui::RichText::new(r.findings.join(", ")).size(11.5));
                            ui.end_row();
                        }
                    });
            });
        if let Some(i) = clicked {
            self.state.select_row(i);
        }
    }

    fn chain_view(&mut self, ui: &mut egui::Ui) {
        let c = self.state.catalog();
        let t = |k: &str| c.ui(k);
        let Some(view) = self.state.item.clone() else {
            if !self.state.rows.is_empty() {
                ui.add_space(6.0);
                ui.weak(t("select_item"));
            }
            return;
        };
        let name = self
            .state
            .rows
            .get(view.row)
            .map(|r| one_line(&r.name))
            .unwrap_or_default();
        section_title(
            ui,
            format!(
                "{} — {}",
                self.help.field_label("analyze", "chain_node"),
                name
            ),
        );
        if view.trees.is_empty() {
            ui.weak(t("no_chain"));
        }
        let mut pick = None;
        ui.columns(2, |cols| {
            let ui = &mut cols[0];
            egui::ScrollArea::vertical()
                .id_salt("trees")
                .max_height(ui.available_height())
                .show(ui, |ui| {
                    for (ti, tree) in view.trees.iter().enumerate() {
                        let col = match tree.status_key {
                            "chain_valid" => GREEN,
                            "chain_untrusted" => AMBER,
                            _ => RED,
                        };
                        ui.horizontal_wrapped(|ui| {
                            badge(ui, &t(tree.status_key), col);
                            ui.weak(format!(
                                "{} {} ({}) · {} {}",
                                t("at"),
                                tree.at,
                                tree.at_source,
                                t("purpose"),
                                tree.purpose
                            ));
                        });
                        for (ni, n) in tree.nodes.iter().enumerate() {
                            ui.horizontal(|ui| {
                                let indent = 18.0 * ni as f32;
                                let (rect, _) = ui.allocate_exact_size(
                                    egui::vec2(indent + 14.0, 18.0),
                                    egui::Sense::hover(),
                                );
                                if ni > 0 {
                                    let x = rect.min.x + indent - 9.0;
                                    let p = ui.painter();
                                    let s = egui::Stroke::new(1.5, egui::Color32::from_gray(110));
                                    p.line_segment(
                                        [
                                            egui::pos2(x, rect.min.y - 8.0),
                                            egui::pos2(x, rect.center().y),
                                        ],
                                        s,
                                    );
                                    p.line_segment(
                                        [
                                            egui::pos2(x, rect.center().y),
                                            egui::pos2(rect.max.x - 2.0, rect.center().y),
                                        ],
                                        s,
                                    );
                                }
                                let (bt, bc) = match n.badge {
                                    Badge::Ok => (t(n.badge.key()), GREEN),
                                    Badge::Error => (t(n.badge.key()), RED),
                                    Badge::Incomplete => (t(n.badge.key()), AMBER),
                                };
                                badge(ui, &bt, bc);
                                if n.anchor.is_some() {
                                    badge(ui, &t("badge_anchor"), CYAN);
                                }
                                let sel = view.selected == Some((ti, ni));
                                if self
                                    .help
                                    .field_tip(
                                        ui.selectable_label(
                                            sel,
                                            egui::RichText::new(one_line(&n.subject)).strong(),
                                        ),
                                        "analyze",
                                        "chain_node",
                                    )
                                    .clicked()
                                {
                                    pick = Some((ti, ni));
                                }
                            });
                            ui.horizontal(|ui| {
                                ui.add_space(18.0 * ni as f32 + 18.0);
                                ui.vertical(|ui| {
                                    let reason = format!(
                                        "OpenSSL {}: {}",
                                        n.openssl_code,
                                        one_line(&n.reason)
                                    );
                                    ui.label(
                                        egui::RichText::new(reason)
                                            .size(11.5)
                                            .color(if n.openssl_code == 0 { MIST } else { RED }),
                                    );
                                    if let Some(r) = &n.revocation {
                                        ui.label(
                                            egui::RichText::new(format!(
                                                "{}: {}",
                                                t("revocation"),
                                                one_line(r)
                                            ))
                                            .size(11.0)
                                            .weak(),
                                        );
                                    }
                                    if let Some(a) = &n.anchor {
                                        ui.label(
                                            egui::RichText::new(format!(
                                                "{}: {}",
                                                t("anchor"),
                                                one_line(a)
                                            ))
                                            .size(11.0)
                                            .color(CYAN),
                                        );
                                    }
                                    if let Some(l) = &n.trust_list {
                                        ui.label(
                                            egui::RichText::new(one_line(l)).size(11.0).weak(),
                                        );
                                    }
                                });
                            });
                        }
                        for e in tree.errors.iter().chain(&tree.notes) {
                            ui.label(egui::RichText::new(one_line(e)).size(11.0).weak());
                        }
                        ui.separator();
                    }
                    for e in &view.errors {
                        ui.colored_label(AMBER, one_line(e));
                    }
                });
            let ui = &mut cols[1];
            egui::ScrollArea::vertical()
                .id_salt("fields")
                .max_height(ui.available_height())
                .show(ui, |ui| {
                    if let Some(n) = view.selected_node() {
                        ui.label(egui::RichText::new(t("fields")).strong().color(CYAN));
                        let value_w = (ui.available_width() - 150.0).max(120.0);
                        egui::Grid::new("fields-grid")
                            .num_columns(2)
                            .striped(true)
                            .spacing([10.0, 3.0])
                            .max_col_width(value_w)
                            .show(ui, |ui| {
                                for (k, v) in cert_fields(&n.cert) {
                                    ui.label(egui::RichText::new(t(k)).size(11.5).weak());
                                    ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(all_lines(&v))
                                                .size(11.5)
                                                .monospace(),
                                        )
                                        .wrap_mode(egui::TextWrapMode::Wrap),
                                    );
                                    ui.end_row();
                                }
                            });
                    }
                    if !view.certificate_text.is_empty() {
                        let header = egui::CollapsingHeader::new(
                            self.help.field_label("analyze", "certificate_text"),
                        )
                        .default_open(true)
                        .show(ui, |ui| {
                            let mut txt = view.certificate_text.clone();
                            self.help.field_tip(
                                ui.add(
                                    egui::TextEdit::multiline(&mut txt)
                                        .code_editor()
                                        .interactive(false)
                                        .desired_width(f32::INFINITY),
                                ),
                                "analyze",
                                "certificate_text",
                            );
                        });
                        self.help
                            .field_tip(header.header_response, "analyze", "certificate_text");
                    }
                });
        });
        if let Some((a, b)) = pick {
            self.state.select_node(a, b);
        }
    }

    fn analyze_tab(&mut self, ui: &mut egui::Ui) {
        let running = self.state.is_running();
        egui::Panel::left("analyze-options")
            .default_size(520.0)
            .resizable(true)
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("analyze-left")
                    .show(ui, |ui| {
                        ui.add_enabled_ui(!running, |ui| {
                            self.evidence_section(ui);
                            self.options_section(ui);
                            self.hashing_section(ui);
                            self.report_section(ui);
                            self.trust_section(ui);
                        });
                        self.run_section(ui);
                    });
            });
        egui::CentralPanel::default().show(ui, |ui| {
            self.results_table(ui);
            self.chain_view(ui);
        });
    }

    // ---------------------------------------------------------------------------------------------------------
    // Create tab
    // ---------------------------------------------------------------------------------------------------------

    fn ca_section(&mut self, ui: &mut egui::Ui) {
        let c = self.state.catalog();
        let t = |k: &str| c.ui(k);
        let ctx = ui.ctx().clone();
        let busy = self.state.create.busy;
        section_title(ui, self.help.field_label("create", "ca_folder"));
        ui.horizontal(|ui| {
            if self
                .help
                .field_tip(
                    entry(
                        ui,
                        &mut self.state.create.ca_entry,
                        &t("ca_folder_hint"),
                        400.0,
                    ),
                    "create",
                    "ca_folder",
                )
                .changed()
            {
                self.state.create.verify = None;
            }
            if let Some(d) = browse(ui, true, |ui| {
                self.help
                    .field_tip(ui.button(t("browse")), "create", "browse_ca_folder")
            }) {
                self.state.create.verify = None;
                self.state.create.ca_entry = d.display().to_string();
            }
        });
        self.state.create.sync_ca_secrets();
        ui.horizontal(|ui| {
            if self
                .help
                .field_tip(
                    ui.add_enabled(!busy, egui::Button::new(t("open_ca"))),
                    "create",
                    "open_ca",
                )
                .clicked()
            {
                let op = self.state.create_open_ca();
                self.spawn_op(&ctx, op, false);
            }
            if self
                .help
                .field_tip(
                    ui.add_enabled(!busy, egui::Button::new(t("verify_ca"))),
                    "create",
                    "verify_ca",
                )
                .clicked()
            {
                let op = self.state.create_verify_ca();
                self.spawn_op(&ctx, op, false);
            }
        });
        if let Some(e) = &self.state.create.ca_error {
            ui.colored_label(RED, e);
        }
        match &self.state.create.verify {
            Some(Ok(n)) => {
                ui.colored_label(
                    GREEN,
                    format!("{} ({} {})", t("verify_ok"), n, t("records")),
                );
            }
            Some(Err(e)) => {
                ui.colored_label(RED, format!("{}: {}", t("verify_failed"), e));
            }
            None => {}
        }
        if let Some(v) = &self.state.create.ca {
            let f = &v.folder;
            egui::Grid::new("ca-grid")
                .num_columns(2)
                .spacing([10.0, 3.0])
                .show(ui, |ui| {
                    let rows = [
                        ("ca_id", format!("{} ({:?})", f.ca_id, f.kind)),
                        ("f_subject", f.subject.clone()),
                        ("f_serial", f.serial_hex.clone()),
                        ("validity", format!("{} -> {}", f.not_before, f.not_after)),
                        (
                            "key_location",
                            match &f.key {
                                rv_certcheck_core::certs::KeyLocation::EncryptedFile {
                                    path,
                                    ..
                                } => path.clone(),
                                rv_certcheck_core::certs::KeyLocation::Pkcs11 {
                                    token_serial,
                                    key_id_hex,
                                    ..
                                } => {
                                    format!("token {token_serial} · key {key_id_hex}")
                                }
                            },
                        ),
                        (
                            "profiles",
                            f.allowed_profiles
                                .iter()
                                .map(|p| p.name())
                                .collect::<Vec<_>>()
                                .join(", "),
                        ),
                        ("ca_records", v.records.to_string()),
                        ("f_sha256", f.certificate_sha256.clone()),
                    ];
                    for (k, val) in rows {
                        ui.label(egui::RichText::new(t(k)).weak());
                        ui.label(egui::RichText::new(val).monospace().size(11.5));
                        ui.end_row();
                    }
                });
            ui.label(egui::RichText::new(format!("{} ({})", t("issued"), v.issued.len())).strong());
            egui::ScrollArea::vertical()
                .max_height(180.0)
                .id_salt("issued")
                .show(ui, |ui| {
                    egui::Grid::new("issued-grid")
                        .striped(true)
                        .num_columns(4)
                        .spacing([8.0, 3.0])
                        .show(ui, |ui| {
                            for r in &v.issued {
                                ui.monospace(&r.serial[..r.serial.len().min(12)])
                                    .on_hover_text(&r.serial);
                                ui.label(&r.profile);
                                ui.label(egui::RichText::new(&r.subject).size(11.5));
                                match &r.revoked {
                                    Some(why) => {
                                        badge(ui, &format!("{} · {}", t("revoked"), why), RED)
                                    }
                                    None => badge(
                                        ui,
                                        &format!("{} {}", t("valid_until"), r.not_after),
                                        GREEN,
                                    ),
                                }
                                ui.end_row();
                            }
                        });
                });
        }
        section_title(ui, self.help.field_label("create", "runs_folder"));
        ui.horizontal(|ui| {
            self.help.field_tip(
                ui.add(
                    egui::TextEdit::singleline(&mut self.state.create.out_dir).desired_width(280.0),
                ),
                "create",
                "runs_folder",
            );
            if let Some(d) = browse(ui, true, |ui| {
                self.help
                    .field_tip(ui.button(t("browse")), "create", "browse_runs_folder")
            }) {
                self.state.create.out_dir = d.display().to_string();
            }
        });
        ui.weak(t("runs_folder_note"));
        section_title(ui, t("tokens"));
        ui.horizontal(|ui| {
            self.help.field_tip(
                entry(
                    ui,
                    &mut self.state.create.token_module,
                    &self.help.field_label("create", "token_module"),
                    280.0,
                ),
                "create",
                "token_module",
            );
            if self
                .help
                .field_tip(
                    ui.add_enabled(!busy, egui::Button::new(t("list_tokens"))),
                    "create",
                    "list_tokens",
                )
                .clicked()
            {
                let op = self.state.create_list_tokens();
                self.spawn_op(&ctx, op, false);
            }
        });
        for tk in self.state.create.current_tokens() {
            ui.label(
                egui::RichText::new(format!(
                    "slot {} · {} · {}",
                    tk.slot_id,
                    tk.slot_description,
                    if tk.token_present {
                        format!(
                            "{} ({})",
                            tk.label.clone().unwrap_or_default(),
                            tk.serial.clone().unwrap_or_default()
                        )
                    } else {
                        t("no_token")
                    }
                ))
                .size(11.5),
            );
        }
    }

    /// The key part of a wizard: encrypted file or token (with the token list), and the secret.
    fn key_form(&mut self, ui: &mut egui::Ui, w: Wizard, new_key: bool, file_only: bool) {
        let c = self.state.catalog();
        let t = |k: &str| c.ui(k);
        let mode = match w {
            Wizard::NewRoot => self.state.create.root.key.mode,
            Wizard::Import => self.state.create.import.key.mode,
            Wizard::Issue => self.state.create.issue.key.mode,
            _ => self.state.create.csr.key.mode,
        };
        if !file_only {
            ui.horizontal(|ui| {
                ui.label(t("key_location"));
                let mut m = mode;
                self.help.field_tip(
                    ui.radio_value(&mut m, KeyMode::File, t("key_file_mode")),
                    "create",
                    "key_file_mode",
                );
                self.help.field_tip(
                    ui.radio_value(&mut m, KeyMode::Token, t("key_token_mode")),
                    "create",
                    "key_token_mode",
                );
                if m != mode {
                    self.state.create_set_key_mode(w, m);
                }
            });
        }
        let serials: Vec<String> = self
            .state
            .create
            .current_tokens()
            .iter()
            .filter(|x| x.token_present)
            .filter_map(|x| x.serial.clone())
            .collect();
        let mut use_serial = None;
        let f: &mut KeyForm = match w {
            Wizard::NewRoot => &mut self.state.create.root.key,
            Wizard::Import => &mut self.state.create.import.key,
            Wizard::Issue => &mut self.state.create.issue.key,
            _ => &mut self.state.create.csr.key,
        };
        egui::Grid::new(("key-grid", w.name()))
            .num_columns(2)
            .spacing([10.0, 5.0])
            .show(ui, |ui| match f.mode {
                KeyMode::File => {
                    ui.label(if new_key {
                        self.help.field_label("create", "key_file")
                    } else {
                        self.help.field_label("create", "existing_key")
                    });
                    let key_path = entry(
                        ui,
                        &mut f.key_file,
                        &t(if new_key {
                            "key_file_default"
                        } else {
                            "key_file_existing"
                        }),
                        300.0,
                    );
                    if new_key {
                        self.help.field_tip(key_path, "create", "key_file");
                    } else {
                        self.help.field_tip(key_path, "create", "existing_key");
                    }
                    ui.end_row();
                    ui.label(if new_key {
                        self.help.field_label("create", "key_password")
                    } else {
                        self.help.field_label("create", "import_key_password")
                    });
                    let r = masked(ui, &mut f.password, 200.0);
                    if new_key {
                        self.help.field_tip(r, "create", "key_password");
                    } else {
                        self.help.field_tip(r, "create", "import_key_password");
                    }
                    ui.end_row();
                    if new_key {
                        ui.label(self.help.field_label("create", "password_again"));
                        self.help.field_tip(
                            masked(ui, &mut f.password_again, 200.0),
                            "create",
                            "password_again",
                        );
                        ui.end_row();
                    }
                }
                KeyMode::Token => {
                    ui.label(self.help.field_label("create", "module"));
                    self.help.field_tip(
                        entry(ui, &mut f.module, &t("module_hint"), 300.0),
                        "create",
                        "module",
                    );
                    ui.end_row();
                    ui.label(self.help.field_label("create", "token_serial"));
                    ui.horizontal(|ui| {
                        self.help.field_tip(
                            entry(ui, &mut f.token_serial, "", 160.0),
                            "create",
                            "token_serial",
                        );
                        if !serials.is_empty() {
                            self.help.field_tip(
                                egui::ComboBox::from_id_salt(("tok", w.name()))
                                    .selected_text(self.help.field_label("create", "pick_token"))
                                    .show_ui(ui, |ui| {
                                        for s in &serials {
                                            if ui
                                                .selectable_label(f.token_serial == *s, s)
                                                .clicked()
                                            {
                                                use_serial = Some(s.clone());
                                            }
                                        }
                                    })
                                    .response,
                                "create",
                                "pick_token",
                            );
                        } else {
                            self.help.field_tip(
                                ui.weak(t("list_tokens_first")),
                                "create",
                                "pick_token",
                            );
                        }
                    });
                    ui.end_row();
                    // After the module and serial fields, before the PIN field is drawn.
                    f.sync_pin();
                    ui.label(self.help.field_label("create", "key_label"));
                    self.help.field_tip(
                        entry(ui, &mut f.key_label, &t("key_label_hint"), 200.0),
                        "create",
                        "key_label",
                    );
                    ui.end_row();
                    if !new_key {
                        ui.label(self.help.field_label("create", "key_id"));
                        self.help.field_tip(
                            entry(ui, &mut f.key_id, "3f9a0c…", 200.0),
                            "create",
                            "key_id",
                        );
                        ui.end_row();
                    }
                    ui.label(if new_key {
                        self.help.field_label("create", "pin")
                    } else {
                        self.help.field_label("create", "import_pin")
                    });
                    let r = masked(ui, &mut f.pin, 160.0);
                    if new_key {
                        self.help.field_tip(r, "create", "pin");
                    } else {
                        self.help.field_tip(r, "create", "import_pin");
                    }
                    ui.end_row();
                }
            });
        if let Some(s) = use_serial {
            self.state.create_use_token(w, &s);
        }
    }

    fn wizard_form(&mut self, ui: &mut egui::Ui, w: Wizard) {
        let c = self.state.catalog();
        let t = |k: &str| c.ui(k);
        ui.weak(t(&format!("{}_help", w.key())));
        ui.add_space(4.0);
        match w {
            Wizard::NewRoot => {
                let f = &mut self.state.create.root;
                egui::Grid::new("root-grid")
                    .num_columns(2)
                    .spacing([10.0, 5.0])
                    .show(ui, |ui| {
                        ui.label(self.help.field_label("create", "new_ca_folder"));
                        self.help.field_tip(
                            entry(ui, &mut f.ca_dir, &t("new_ca_folder_hint"), 300.0),
                            "create",
                            "new_ca_folder",
                        );
                        ui.end_row();
                        ui.label(self.help.field_label("create", "ca_id"));
                        self.help.field_tip(
                            entry(ui, &mut f.ca_id, "rakvor-root-2026", 200.0),
                            "create",
                            "ca_id",
                        );
                        ui.end_row();
                        ui.label(self.help.field_label("create", "subject"));
                        self.help.field_tip(
                            entry(
                                ui,
                                &mut f.subject,
                                "C=CO,O=Rakvor SAS,CN=Rakvor Root CA 2026",
                                320.0,
                            ),
                            "create",
                            "subject",
                        );
                        ui.end_row();
                        ui.label(self.help.field_label("create", "key_type"));
                        self.help.field_tip(
                            key_type_combo(ui, "root-kt", &mut f.key_type),
                            "create",
                            "key_type",
                        );
                        ui.end_row();
                        ui.label(self.help.field_label("create", "validity_days"));
                        self.help.field_tip(
                            entry(ui, &mut f.validity_days, "7300", 80.0),
                            "create",
                            "validity_days",
                        );
                        ui.end_row();
                    });
                self.key_form(ui, w, true, false);
                if self.state.create.root.key.mode == KeyMode::Token {
                    let mut on = self.state.create.root.confirm_root;
                    if self
                        .help
                        .field_tip(
                            ui.checkbox(
                                &mut on,
                                egui::RichText::new(format!(
                                    "{}{}",
                                    t("confirm_root"),
                                    crate::help::REQUIRED_MARK
                                ))
                                .color(AMBER)
                                .strong(),
                            ),
                            "create",
                            "confirm_root",
                        )
                        .changed()
                    {
                        self.state.create_set_confirm_root(on);
                    }
                    ui.weak(t("confirm_root_note"));
                }
            }
            Wizard::Import => {
                let f = &mut self.state.create.import;
                egui::Grid::new("import-grid")
                    .num_columns(2)
                    .spacing([10.0, 5.0])
                    .show(ui, |ui| {
                        ui.label(self.help.field_label("create", "new_ca_folder"));
                        self.help.field_tip(
                            entry(ui, &mut f.ca_dir, &t("new_ca_folder_hint"), 300.0),
                            "create",
                            "new_ca_folder",
                        );
                        ui.end_row();
                        ui.label(self.help.field_label("create", "ca_id"));
                        self.help.field_tip(
                            entry(ui, &mut f.ca_id, "rakvor-issuing-2026", 200.0),
                            "create",
                            "ca_id",
                        );
                        ui.end_row();
                        ui.label(self.help.field_label("create", "ca_cert_file"));
                        self.help.field_tip(
                            entry(ui, &mut f.cert_file, "certs/<SERIAL>.crt", 300.0),
                            "create",
                            "ca_cert_file",
                        );
                        ui.end_row();
                    });
                self.key_form(ui, w, false, false);
            }
            Wizard::Issue => {
                let profile = self.state.create.issue.profile;
                let mut chosen = None;
                ui.horizontal(|ui| {
                    ui.label(self.help.field_label("create", "profile"));
                    self.help.field_tip(
                        egui::ComboBox::from_id_salt("profile")
                            .selected_text(profile.name())
                            .show_ui(ui, |ui| {
                                for (p, enabled, why) in profile_choices() {
                                    let r = ui.add_enabled(
                                        enabled,
                                        egui::Button::selectable(profile == p, p.name()),
                                    );
                                    let r = match why {
                                        Some(k) => r.on_disabled_hover_text(t(k)),
                                        None => r,
                                    };
                                    if r.clicked() {
                                        chosen = Some(p);
                                    }
                                }
                            })
                            .response,
                        "create",
                        "profile",
                    );
                    ui.weak(t(&format!(
                        "profile_{}_help",
                        profile.name().replace('-', "_")
                    )));
                });
                ui.weak(format!(
                    "client-internal: {}",
                    t("profile_client_internal_reason")
                ));
                if let Some(p) = chosen
                    && let Err(e) = self.state.create_set_profile(p)
                {
                    self.create_notice = Some(e);
                }
                let examiner = profile == IssueProfile::Examiner;
                let f = &mut self.state.create.issue;
                egui::Grid::new("issue-grid")
                    .num_columns(2)
                    .spacing([10.0, 5.0])
                    .show(ui, |ui| {
                        let from_csr = f.use_csr && !examiner;
                        ui.label(if from_csr {
                            self.help.field_label("create", "csr_subject")
                        } else {
                            self.help.field_label("create", "subject")
                        });
                        let r = entry(ui, &mut f.subject, "C=CO,O=Rakvor SAS,CN=Ana Ruiz", 320.0);
                        if from_csr {
                            self.help.field_tip(r, "create", "csr_subject");
                        } else {
                            self.help.field_tip(r, "create", "subject");
                        }
                        ui.end_row();
                        let tls = profile == IssueProfile::TlsServer && !f.use_csr;
                        ui.label(if tls {
                            self.help.field_label("create", "tls_sans")
                        } else {
                            self.help.field_label("create", "sans")
                        });
                        let r = entry(
                            ui,
                            &mut f.sans,
                            "dns:hub.rakvor.local email:ana.ruiz@rakvor.co",
                            320.0,
                        );
                        if tls {
                            self.help.field_tip(r, "create", "tls_sans");
                        } else {
                            self.help.field_tip(r, "create", "sans");
                        }
                        ui.end_row();
                        ui.label(self.help.field_label("create", "validity_days"));
                        self.help.field_tip(
                            entry(ui, &mut f.validity_days, "825", 80.0),
                            "create",
                            "validity_days",
                        );
                        ui.end_row();
                        if !examiner {
                            ui.label(t("from_csr"));
                            ui.horizontal(|ui| {
                                self.help.field_tip(
                                    ui.checkbox(&mut f.use_csr, ""),
                                    "create",
                                    "from_csr",
                                );
                                self.help.field_tip(
                                    ui.add_enabled(
                                        f.use_csr,
                                        egui::TextEdit::singleline(&mut f.csr_file)
                                            .hint_text(self.help.field_label("create", "csr_file"))
                                            .desired_width(260.0),
                                    ),
                                    "create",
                                    "csr_file",
                                );
                            });
                            ui.end_row();
                        }
                        if !f.use_csr || examiner {
                            ui.label(self.help.field_label("create", "key_type"));
                            self.help.field_tip(
                                key_type_combo(ui, "issue-kt", &mut f.key_type),
                                "create",
                                "key_type",
                            );
                            ui.end_row();
                        }
                        ui.label(self.help.field_label("create", "ca_secret"));
                        self.help.field_tip(
                            masked(ui, &mut f.ca_secret, 200.0),
                            "create",
                            "ca_secret",
                        );
                        ui.end_row();
                        if examiner {
                            ui.label(self.help.field_label("create", "p12_new_password"));
                            self.help.field_tip(
                                masked(ui, &mut f.p12_password, 200.0),
                                "create",
                                "p12_new_password",
                            );
                            ui.end_row();
                            ui.label(self.help.field_label("create", "password_again"));
                            self.help.field_tip(
                                masked(ui, &mut f.p12_again, 200.0),
                                "create",
                                "password_again",
                            );
                            ui.end_row();
                        }
                    });
                if !self.state.create.issue.use_csr || examiner {
                    self.key_form(ui, w, true, examiner);
                }
            }
            Wizard::Revoke => {
                let serials: Vec<(String, String)> = self
                    .state
                    .create
                    .ca
                    .as_ref()
                    .map(|v| {
                        v.issued
                            .iter()
                            .filter(|r| r.revoked.is_none())
                            .map(|r| (r.serial.clone(), r.subject.clone()))
                            .collect()
                    })
                    .unwrap_or_default();
                let f = &mut self.state.create.revoke;
                egui::Grid::new("revoke-grid")
                    .num_columns(2)
                    .spacing([10.0, 5.0])
                    .show(ui, |ui| {
                        ui.label(self.help.field_label("create", "serial"));
                        self.help.field_tip(
                            egui::ComboBox::from_id_salt("serial")
                                .selected_text(if f.serial.is_empty() {
                                    t("pick_certificate")
                                } else {
                                    f.serial.clone()
                                })
                                .width(320.0)
                                .show_ui(ui, |ui| {
                                    for (s, subj) in &serials {
                                        ui.selectable_value(
                                            &mut f.serial,
                                            s.clone(),
                                            format!("{} · {}", &s[..s.len().min(12)], subj),
                                        );
                                    }
                                })
                                .response,
                            "create",
                            "serial",
                        );
                        ui.end_row();
                        ui.label(self.help.field_label("create", "reason"));
                        self.help.field_tip(
                            egui::ComboBox::from_id_salt("reason")
                                .selected_text(f.reason.clone())
                                .show_ui(ui, |ui| {
                                    for r in REVOCATION_REASONS {
                                        ui.selectable_value(&mut f.reason, r.to_string(), r);
                                    }
                                })
                                .response,
                            "create",
                            "reason",
                        );
                        ui.end_row();
                        ui.label(self.help.field_label("create", "revoked_at"));
                        self.help.field_tip(
                            entry(ui, &mut f.at, &t("now_hint"), 200.0),
                            "create",
                            "revoked_at",
                        );
                        ui.end_row();
                    });
            }
            Wizard::Crl => {
                let f = &mut self.state.create.crl;
                egui::Grid::new("crl-grid")
                    .num_columns(2)
                    .spacing([10.0, 5.0])
                    .show(ui, |ui| {
                        ui.label(self.help.field_label("create", "next_update_days"));
                        self.help.field_tip(
                            entry(ui, &mut f.next_update_days, "30", 80.0),
                            "create",
                            "next_update_days",
                        );
                        ui.end_row();
                        ui.label(self.help.field_label("create", "ca_secret"));
                        self.help.field_tip(
                            masked(ui, &mut f.ca_secret, 200.0),
                            "create",
                            "ca_secret",
                        );
                        ui.end_row();
                    });
            }
            Wizard::Csr => {
                let f = &mut self.state.create.csr;
                egui::Grid::new("csr-grid")
                    .num_columns(2)
                    .spacing([10.0, 5.0])
                    .show(ui, |ui| {
                        ui.label(self.help.field_label("create", "subject"));
                        self.help.field_tip(
                            entry(
                                ui,
                                &mut f.subject,
                                "C=CO,O=Rakvor SAS,CN=www.rakvor.co",
                                320.0,
                            ),
                            "create",
                            "subject",
                        );
                        ui.end_row();
                        ui.label(self.help.field_label("create", "sans"));
                        self.help.field_tip(
                            entry(ui, &mut f.sans, "dns:www.rakvor.co", 320.0),
                            "create",
                            "sans",
                        );
                        ui.end_row();
                        ui.label(self.help.field_label("create", "key_type"));
                        self.help.field_tip(
                            key_type_combo(ui, "csr-kt", &mut f.key_type),
                            "create",
                            "key_type",
                        );
                        ui.end_row();
                        ui.label(self.help.field_label("create", "csr_out"));
                        self.help.field_tip(
                            entry(ui, &mut f.csr_out, "www.csr", 300.0),
                            "create",
                            "csr_out",
                        );
                        ui.end_row();
                    });
                self.key_form(ui, w, true, false);
            }
            Wizard::Lab => {
                let f = &mut self.state.create.lab;
                egui::Grid::new("lab-grid")
                    .num_columns(2)
                    .spacing([10.0, 5.0])
                    .show(ui, |ui| {
                        ui.label(self.help.field_label("create", "lab_set"));
                        ui.horizontal(|ui| {
                            self.help.field_tip(
                                ui.radio_value(&mut f.set, "full".to_string(), "full"),
                                "create",
                                "lab_set",
                            );
                            self.help.field_tip(
                                ui.radio_value(&mut f.set, "minimal".to_string(), "minimal"),
                                "create",
                                "lab_set",
                            );
                        });
                        ui.end_row();
                        ui.label(self.help.field_label("create", "seed"));
                        self.help
                            .field_tip(entry(ui, &mut f.seed, "1", 80.0), "create", "seed");
                        ui.end_row();
                        ui.label(self.help.field_label("create", "base_time"));
                        self.help.field_tip(
                            entry(ui, &mut f.base_time, "2026-01-01T00:00:00Z", 200.0),
                            "create",
                            "base_time",
                        );
                        ui.end_row();
                        ui.label(self.help.field_label("create", "lab_out"));
                        self.help.field_tip(
                            entry(ui, &mut f.out_dir, "lab-full-1", 300.0),
                            "create",
                            "lab_out",
                        );
                        ui.end_row();
                    });
                ui.weak(rv_certcheck_core::creation::LAB_NOTICE);
            }
        }
    }

    fn create_result(&mut self, ui: &mut egui::Ui) {
        let c = self.state.catalog();
        let t = |k: &str| c.ui(k);
        let Some(o) = self.state.create.last.clone() else {
            return;
        };
        ui.separator();
        let (title, col) = if o.ok {
            (t("op_done"), GREEN)
        } else {
            (t("op_failed"), RED)
        };
        ui.horizontal(|ui| {
            badge(ui, &title, col);
            ui.label(egui::RichText::new(&o.command).strong());
            ui.weak(&o.run_id);
        });
        if let Some(e) = &o.error {
            ui.colored_label(RED, e);
        }
        for l in &o.summary {
            ui.monospace(l);
        }
        if !o.files.is_empty() {
            ui.label(egui::RichText::new(t("files_written")).strong());
            egui::Grid::new("files-grid")
                .striped(true)
                .num_columns(3)
                .spacing([8.0, 2.0])
                .show(ui, |ui| {
                    for (role, path, sha) in &o.files {
                        ui.label(role);
                        ui.monospace(path.display().to_string());
                        ui.monospace(&sha[..sha.len().min(16)]).on_hover_text(sha);
                        ui.end_row();
                    }
                });
        }
        ui.horizontal(|ui| {
            if let Some(f) = self.state.create.last_folder.clone()
                && self
                    .help
                    .field_tip(ui.button(t("open_folder")), "create", "open_folder")
                    .clicked()
            {
                open_path(&f);
            }
            if !o.report_dir.as_os_str().is_empty()
                && self
                    .help
                    .field_tip(ui.button(t("open_report")), "create", "open_report")
                    .clicked()
            {
                open_path(&o.report_dir.join("report.txt"));
            }
            if !o.log_dir.as_os_str().is_empty()
                && self
                    .help
                    .field_tip(ui.button(t("open_logs")), "create", "open_logs")
                    .clicked()
            {
                open_path(&o.log_dir);
            }
        });
    }

    fn create_tab(&mut self, ui: &mut egui::Ui) {
        let c = self.state.catalog();
        let t = |k: &str| c.ui(k);
        let busy = self.state.create.busy;
        egui::Panel::left("create-ca")
            .default_size(520.0)
            .resizable(true)
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("create-left")
                    .show(ui, |ui| {
                        ui.add_enabled_ui(!busy, |ui| self.ca_section(ui));
                    });
            });
        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("create-main")
                .show(ui, |ui| {
                    section_title(ui, t("wizards"));
                    ui.horizontal_wrapped(|ui| {
                        for w in Wizard::ALL {
                            let on = self.state.create.wizard == Some(w);
                            let r =
                                ui.add_enabled(!busy, egui::Button::selectable(on, t(&w.key())));
                            let response = match w {
                                Wizard::NewRoot => self.help.field_tip(r, "create", "wz_new_root"),
                                Wizard::Import => self.help.field_tip(r, "create", "wz_import"),
                                Wizard::Issue => self.help.field_tip(r, "create", "wz_issue"),
                                Wizard::Revoke => self.help.field_tip(r, "create", "wz_revoke"),
                                Wizard::Crl => self.help.field_tip(r, "create", "wz_crl"),
                                Wizard::Csr => self.help.field_tip(r, "create", "wz_csr"),
                                Wizard::Lab => self.help.field_tip(r, "create", "wz_lab"),
                            };
                            if response.clicked() {
                                self.create_notice = None;
                                self.state
                                    .create_set_wizard(if on { None } else { Some(w) });
                            }
                        }
                    });
                    ui.colored_label(AMBER, t("internal_notice"));
                    if let Some(w) = self.state.create.wizard {
                        ui.separator();
                        ui.label(egui::RichText::new(t(&w.key())).strong().size(15.0));
                        if w.needs_ca() && self.state.create.ca.is_none() {
                            ui.colored_label(AMBER, t("err_open_ca_first"));
                        }
                        ui.add_enabled_ui(!busy, |ui| self.wizard_form(ui, w));
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            let run = egui::Button::new(
                                egui::RichText::new(t("run_wizard"))
                                    .strong()
                                    .color(egui::Color32::WHITE),
                            )
                            .fill(BLUE);
                            if self
                                .help
                                .field_tip(ui.add_enabled(!busy, run), "create", "run_wizard")
                                .clicked()
                            {
                                let ctx = ui.ctx().clone();
                                let op = self.state.create_prepare();
                                self.spawn_op(&ctx, op, false);
                            }
                            if busy {
                                ui.spinner();
                                ui.weak(t("working"));
                            }
                            if let Some(n) = &self.create_notice {
                                ui.colored_label(AMBER, n);
                            }
                        });
                    } else if let Some(n) = &self.create_notice {
                        // Show, Verify and List tokens run without a wizard.
                        ui.colored_label(AMBER, n);
                    }
                    self.create_result(ui);
                });
        });
    }

    // ---------------------------------------------------------------------------------------------------------
    // Trust lists tab
    // ---------------------------------------------------------------------------------------------------------

    fn trust_tab(&mut self, ui: &mut egui::Ui) {
        let c: &'static Catalog = self.state.catalog();
        let t = |k: &str| c.ui(k);
        let busy = self.state.create.busy;
        let ctx = ui.ctx().clone();
        egui::Panel::left("trust-left")
            .default_size(620.0)
            .resizable(true)
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("trust-left-s")
                    .show(ui, |ui| {
                        section_title(ui, self.help.field_label("trust_lists", "tl_store"));
                        ui.horizontal(|ui| {
                            let r = self.help.field_tip(
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.state.trust.store_dir)
                                        .desired_width(360.0),
                                ),
                                "trust_lists",
                                "tl_store",
                            );
                            let refresh = self
                                .help
                                .field_tip(ui.button(t("refresh")), "trust_lists", "refresh")
                                .clicked();
                            if r.lost_focus() || refresh {
                                self.state.trust.refresh();
                            }
                        });
                        section_title(ui, t("tl_import"));
                        ui.horizontal(|ui| {
                            let mut k = self.state.trust.import_list;
                            self.help.field_tip(
                                ui.radio_value(&mut k, TrustListKind::Eu, t("tl_eu")),
                                "trust_lists",
                                "tl_eu",
                            );
                            self.help.field_tip(
                                ui.radio_value(&mut k, TrustListKind::Co, t("tl_co")),
                                "trust_lists",
                                "tl_co",
                            );
                            if k != self.state.trust.import_list {
                                self.state.trust_set_import_list(k);
                            }
                        });
                        ui.horizontal(|ui| {
                            self.help.field_tip(
                                entry(
                                    ui,
                                    &mut self.state.trust.import_file,
                                    &self.help.field_label("trust_lists", "import_file"),
                                    320.0,
                                ),
                                "trust_lists",
                                "import_file",
                            );
                            if let Some(f) = browse(ui, false, |ui| {
                                self.help.field_tip(
                                    ui.button(t("browse")),
                                    "trust_lists",
                                    "browse_import_file",
                                )
                            }) {
                                self.state.trust.import_file = f.display().to_string();
                            }
                            if self
                                .help
                                .field_tip(
                                    ui.add_enabled(!busy, egui::Button::new(t("tl_import_button"))),
                                    "trust_lists",
                                    "tl_import_button",
                                )
                                .clicked()
                            {
                                let op = self.state.trust_import();
                                self.spawn_op(&ctx, op, true);
                            }
                        });
                        ui.weak(t("tl_signature_note"));
                        if let Some(n) = &self.trust_notice {
                            ui.colored_label(AMBER, n);
                        }
                        if let Some(o) = &self.state.create.last
                            && o.command == "trust-list import"
                        {
                            let col = if o.ok { GREEN } else { RED };
                            ui.colored_label(
                                col,
                                o.error
                                    .clone()
                                    .or_else(|| o.summary.first().cloned())
                                    .unwrap_or_default(),
                            );
                        }
                        if let Some(e) = &self.state.trust.error {
                            ui.colored_label(RED, e);
                        }
                        section_title(
                            ui,
                            format!(
                                "{} ({})",
                                t("tl_snapshots"),
                                self.state.trust.snapshots.len()
                            ),
                        );
                        let mut inspect = None;
                        let mut anchor = None;
                        let used = self.state.analysis.anchor_lists.clone();
                        egui::Grid::new("snap-grid")
                            .striped(true)
                            .num_columns(5)
                            .spacing([8.0, 3.0])
                            .show(ui, |ui| {
                                for h in ["tl_fetched", "tl_id", "f_sha256", "tl_services", ""] {
                                    ui.label(
                                        egui::RichText::new(if h.is_empty() {
                                            String::new()
                                        } else if h == "tl_id" {
                                            self.help.field_label("trust_lists", "snapshot")
                                        } else {
                                            t(h)
                                        })
                                        .strong()
                                        .color(CYAN),
                                    );
                                }
                                ui.end_row();
                                for (i, s) in self.state.trust.snapshots.iter().enumerate() {
                                    ui.label(&s.fetched_utc);
                                    let sel = self
                                        .state
                                        .trust
                                        .selected
                                        .as_ref()
                                        .is_some_and(|x| x.id == s.id);
                                    if self
                                        .help
                                        .field_tip(
                                            ui.selectable_label(sel, &s.id),
                                            "trust_lists",
                                            "snapshot",
                                        )
                                        .clicked()
                                    {
                                        inspect = Some(i);
                                    }
                                    ui.monospace(&s.sha256[..s.sha256.len().min(16)])
                                        .on_hover_text(&s.sha256);
                                    ui.label(format!("{} / {}", s.services, s.entries));
                                    let spec = anchor_spec(s);
                                    let mut on = used.contains(&spec);
                                    if self
                                        .help
                                        .field_tip(
                                            ui.checkbox(&mut on, t("tl_use_anchor")),
                                            "trust_lists",
                                            "tl_use_anchor",
                                        )
                                        .changed()
                                    {
                                        anchor = Some((spec, on));
                                    }
                                    ui.end_row();
                                }
                            });
                        if let Some(i) = inspect {
                            self.state.trust_inspect(i);
                        }
                        if let Some((s, on)) = anchor {
                            self.state.set_anchor_list(&s, on);
                        }
                    });
            });
        egui::CentralPanel::default().show(ui, |ui| {
            let Some(s) = self.state.trust.selected.clone() else {
                ui.weak(t("tl_pick"));
                return;
            };
            section_title(ui, s.id.clone());
            egui::Grid::new("snap-meta")
                .num_columns(2)
                .spacing([10.0, 3.0])
                .show(ui, |ui| {
                    for (k, v) in [
                        ("tl_source", s.source.clone()),
                        ("tl_fetched", s.fetched_utc.clone()),
                        ("f_sha256", s.sha256.clone()),
                        ("tl_issue_date", s.issue_date.clone().unwrap_or_default()),
                        ("tl_next_update", s.next_update.clone().unwrap_or_default()),
                        ("tl_territory", s.territory.clone().unwrap_or_default()),
                        (
                            "tl_signature",
                            if s.signature_verified {
                                t("yes")
                            } else {
                                t("tl_not_verified")
                            },
                        ),
                    ] {
                        ui.label(egui::RichText::new(t(k)).weak());
                        ui.label(egui::RichText::new(v).monospace().size(11.5));
                        ui.end_row();
                    }
                });
            ui.horizontal(|ui| {
                ui.label(self.help.field_label("trust_lists", "filter"));
                self.help.field_tip(
                    ui.add(
                        egui::TextEdit::singleline(&mut self.state.trust.filter)
                            .desired_width(240.0),
                    ),
                    "trust_lists",
                    "filter",
                );
            });
            let services = self.state.trust.services();
            egui::ScrollArea::vertical()
                .id_salt("services")
                .show(ui, |ui| {
                    egui::Grid::new("svc-grid")
                        .striped(true)
                        .num_columns(5)
                        .spacing([8.0, 3.0])
                        .show(ui, |ui| {
                            for h in ["tl_country", "tl_tsp", "tl_service", "tl_type", "tl_status"]
                            {
                                ui.label(egui::RichText::new(t(h)).strong().color(CYAN));
                            }
                            ui.end_row();
                            for (x, n) in services {
                                ui.label(&x.country);
                                ui.label(egui::RichText::new(&x.tsp_name).size(11.5));
                                ui.label(
                                    egui::RichText::new(format!("{} ({n})", x.service_name))
                                        .size(11.5),
                                );
                                ui.label(
                                    egui::RichText::new(
                                        x.service_type.rsplit('/').next().unwrap_or(""),
                                    )
                                    .size(11.5),
                                )
                                .on_hover_text(&x.service_type);
                                let st = x
                                    .current_status
                                    .rsplit('/')
                                    .next()
                                    .unwrap_or("")
                                    .to_string();
                                let col = if st.contains("granted") || st.contains("accredited") {
                                    GREEN
                                } else {
                                    AMBER
                                };
                                badge(ui, &st, col);
                                ui.end_row();
                            }
                        });
                });
        });
    }

    /// Draws one frame (the eframe entry point and the headless screenshot both call it).
    pub fn draw(&mut self, ui: &mut egui::Ui) {
        if !self.themed {
            apply_theme(ui.ctx());
            self.themed = true;
        }
        self.help.set_lang(&self.state.ui_lang);
        self.drain();
        if self.state.clear_stale_run() {
            self.notice = None;
        }
        if self.rx.is_some() || self.op_rx.is_some() {
            // Keep the elapsed timer moving even when no event arrives (large files).
            ui.ctx().request_repaint_after(Duration::from_millis(200));
        }
        egui::Panel::top("header").show(ui, |ui| {
            ui.add_space(4.0);
            self.header(ui);
        });
        match self.state.tab {
            Tab::Analyze => self.analyze_tab(ui),
            Tab::Create => self.create_tab(ui),
            Tab::TrustLists => self.trust_tab(ui),
        }
        self.help.show(ui.ctx());
        for (action, details) in self.help.take_events() {
            self.state.ui.note(&action, details);
        }
    }

    pub fn help(&self) -> &Help {
        &self.help
    }

    pub fn help_mut(&mut self) -> &mut Help {
        &mut self.help
    }
}

fn absolute(p: &Path) -> String {
    std::path::absolute(p)
        .unwrap_or_else(|_| p.to_path_buf())
        .display()
        .to_string()
}

impl Default for HashInvApp {
    fn default() -> Self {
        Self::new()
    }
}

impl eframe::App for HashInvApp {
    /// Also called while the window is minimized, when `ui` is not.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.handle_close(ctx);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.draw(ui);
    }

    /// The last barrier, for every exit that does not wait in `handle_close` (e.g. a graphics error).
    fn on_exit(&mut self) {
        self.cancel.store(true, Ordering::SeqCst);
        if let Some(worker) = self.worker.take() {
            // There is no window left to show a panic; the audit log without `run_finished` is what tells it.
            let _ = worker.join();
        }
        if let Some(worker) = self.op_worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod launch_tests {
    use super::*;
    use crate::launch::parse_launch_args;

    #[test]
    fn the_window_stays_locked_until_the_result_arrives() {
        for delivered in [true, false] {
            let mut app = HashInvApp::new();
            app.state.phase = crate::state::Phase::Running;
            let (tx, rx) = channel();
            app.rx = Some(rx);
            tx.send(Msg::Event(Event::RunFinished {
                items: 4,
                bytes: 400,
                errors: 0,
                elapsed_ms: 8000,
                high: 0,
                medium: 0,
                low: 0,
                info: 0,
                report_dir: "out/reports/R".into(),
                log_dir: "out/logs/R".into(),
                cancelled: false,
            }))
            .unwrap();
            app.drain();
            assert!(app.state.is_running() && !app.state.can_start() && app.rx.is_some());
            if delivered {
                tx.send(Msg::Done(Ok(RunSummary::default()))).unwrap();
            }
            drop(tx);
            app.drain();
            assert!(!app.state.is_running() && app.rx.is_none());
            assert_eq!(
                matches!(app.state.phase, crate::state::Phase::Failed(_)),
                !delivered
            );
        }
    }

    #[test]
    fn regression_window_drop_idle_and_running() {
        #[derive(Debug)]
        struct DropFile(PathBuf);
        impl egui::DroppedFile for DropFile {
            fn path(&self) -> &std::path::Path {
                &self.0
            }

            fn bytes(&self) -> Result<Vec<u8>, String> {
                unreachable!("evidence drops use only the path")
            }
        }

        for lang in ["en", "es", "fr"] {
            let mut app = HashInvApp::new();
            app.state.ui_lang = lang.into();
            let ctx = egui::Context::default();
            let drop_file = |app: &mut HashInvApp, path: &str| {
                let raw = egui::RawInput {
                    dropped_files: vec![std::sync::Arc::new(DropFile(path.into()))],
                    ..Default::default()
                };
                let mut out = ctx.run_ui(raw, |ui| app.draw(ui));
                out.textures_delta.clear();
            };
            drop_file(&mut app, "idle.jpg");
            assert_eq!(app.state.inputs, [PathBuf::from("idle.jpg")]);
            app.state.phase = crate::state::Phase::Running;
            drop_file(&mut app, "running.jpg");
            assert_eq!(app.state.inputs, [PathBuf::from("idle.jpg")]);
            let message = app.state.catalog().ui("drop_ignored_running");
            assert_ne!(message, "drop_ignored_running");
            assert_eq!(app.notice.as_ref(), Some(&message));
            // The refusal disappears with the run, also when the language changed meanwhile.
            app.state.ui_lang = if lang == "en" { "fr" } else { "en" }.into();
            let (tx, rx) = channel();
            app.rx = Some(rx);
            tx.send(Msg::Done(Err("stopped".into()))).unwrap();
            app.drain();
            assert_eq!(app.notice, None);
        }
    }

    /// Set in the child process of the closing tests below: the folder it works in.
    const CLOSE_CHILD: &str = "RV_TEST_CLOSE_CHILD";

    /// What eframe does when the window goes away: `on_exit`, then the process ends with whatever is still running.
    fn close_the_process(mut app: HashInvApp) -> ! {
        eframe::App::on_exit(&mut app);
        std::process::exit(0)
    }

    fn started_app(dir: &Path, tsa: Option<&str>) -> HashInvApp {
        // A child that hangs must fail its test, not block it.
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_secs(120));
            eprintln!("the child process took too long");
            std::process::exit(2);
        });
        let mut app = HashInvApp::with_inputs([dir.join("evidence.bin")]);
        app.state.out_dir = dir.join("out").display().to_string();
        app.state.timestamp = tsa.is_some();
        app.state.tsa_url = tsa.unwrap_or_default().into();
        app.start(&egui::Context::default());
        assert!(app.state.is_running(), "{:?}", app.notice);
        app
    }

    /// Runs `test` again in a process of its own, which must close itself, and returns the actions in its audit log.
    fn audit_after_close(test: &str, evidence_len: u64) -> Vec<String> {
        let dir = tempfile::tempdir().unwrap();
        std::fs::File::create(dir.path().join("evidence.bin"))
            .and_then(|f| f.set_len(evidence_len))
            .unwrap();
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &format!("app::launch_tests::{test}"),
                "--nocapture",
            ])
            .env(CLOSE_CHILD, dir.path())
            .env("NO_PROXY", "127.0.0.1")
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let run = std::fs::read_dir(dir.path().join("out/logs"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        let audit = run.path().join("audit.jsonl");
        rv_certcheck_core::audit::verify(&audit).unwrap();
        std::fs::read_to_string(audit)
            .unwrap()
            .lines()
            .map(|l| {
                let entry: serde_json::Value = serde_json::from_str(l).unwrap();
                entry["action"].as_str().unwrap().to_string()
            })
            .collect()
    }

    #[test]
    fn closing_during_a_run_still_ends_the_audit_log() {
        if let Some(dir) = std::env::var_os(CLOSE_CHILD) {
            let mut app = started_app(Path::new(&dir), None);
            while app.state.current_item.is_empty() {
                app.drain();
                assert!(app.state.is_running(), "{:?}", app.state.phase);
                std::thread::sleep(Duration::from_millis(1));
            }
            close_the_process(app);
        }
        // Large enough to be still hashing when the window closes.
        let log = audit_after_close("closing_during_a_run_still_ends_the_audit_log", 1 << 28);
        assert!(log.iter().any(|a| a == "run_cancelled"), "{log:?}");
        assert_eq!(log.last().unwrap(), "run_finished", "{log:?}");
    }

    #[test]
    fn closing_during_the_timestamp_request_still_ends_the_audit_log() {
        if let Some(dir) = std::env::var_os(CLOSE_CHILD) {
            let tsa = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", tsa.local_addr().unwrap());
            let app = started_app(Path::new(&dir), Some(&url));
            let (request, _) = tsa.accept().unwrap();
            // The authority does not answer for a while, then drops the connection.
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(1));
                drop(request);
            });
            close_the_process(app);
        }
        let log = audit_after_close(
            "closing_during_the_timestamp_request_still_ends_the_audit_log",
            16,
        );
        assert!(log.iter().any(|a| a == "timestamp_pending"), "{log:?}");
        assert_eq!(log.last().unwrap(), "run_finished", "{log:?}");
    }

    /// An app whose run is `work`, which gets the cancel flag and the channel to the window.
    fn app_running(
        work: impl FnOnce(&AtomicBool, &std::sync::mpsc::Sender<Msg>) + Send + 'static,
    ) -> HashInvApp {
        let mut app = HashInvApp::new();
        app.state.start();
        let (tx, rx) = channel();
        app.rx = Some(rx);
        let cancel = app.cancel.clone();
        app.worker = Some(std::thread::spawn(move || work(&cancel, &tx)));
        app
    }

    /// One pass of the window as eframe runs it (only the logic while minimized) and what it asked eframe to do.
    fn commands(
        app: &mut HashInvApp,
        ctx: &egui::Context,
        close: bool,
        minimized: bool,
    ) -> Vec<egui::ViewportCommand> {
        let mut frame = eframe::Frame::_new_kittest();
        let mut raw = egui::RawInput::default();
        if close {
            let root = raw.viewports.entry(egui::ViewportId::ROOT).or_default();
            root.events.push(egui::ViewportEvent::Close);
        }
        if minimized {
            let mut out = ctx.run_logic(&raw, |ctx| eframe::App::logic(app, ctx, &mut frame));
            out.viewport_commands.remove(&egui::ViewportId::ROOT)
        } else {
            let mut out = ctx.run_ui(raw, |ui| {
                eframe::App::logic(app, ui.ctx(), &mut frame);
                eframe::App::ui(app, ui, &mut frame);
            });
            out.textures_delta.clear();
            out.viewport_output
                .remove(&egui::ViewportId::ROOT)
                .map(|v| v.commands)
        }
        .unwrap_or_default()
    }

    /// The same, as (stay open, close).
    fn pass(
        app: &mut HashInvApp,
        ctx: &egui::Context,
        close: bool,
        minimized: bool,
    ) -> (bool, bool) {
        let commands = commands(app, ctx, close, minimized);
        (
            commands.contains(&egui::ViewportCommand::CancelClose),
            commands.contains(&egui::ViewportCommand::Close),
        )
    }

    fn wait_for_worker(app: &HashInvApp) {
        let limit = Instant::now() + Duration::from_secs(20);
        while app.worker.as_ref().is_some_and(|w| !w.is_finished()) {
            assert!(Instant::now() < limit, "the worker never ended");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn the_window_stays_until_the_cancelled_run_has_ended() {
        for minimized in [false, true] {
            let ctx = egui::Context::default();
            let (finish, wait) = channel::<()>();
            let mut app = app_running(move |cancel, tx| {
                wait.recv_timeout(Duration::from_secs(20)).unwrap();
                assert!(cancel.load(Ordering::SeqCst));
                tx.send(Msg::Done(Ok(RunSummary::default()))).unwrap();
            });
            assert_eq!(pass(&mut app, &ctx, false, minimized), (false, false));
            assert!(!app.cancel.load(Ordering::SeqCst));
            // Every close request is held while the worker is busy, and the window keeps running.
            assert_eq!(pass(&mut app, &ctx, true, minimized), (true, false));
            assert!(app.cancel.load(Ordering::SeqCst));
            assert_eq!(app.notice, Some(app.state.tr("closing")));
            assert_eq!(pass(&mut app, &ctx, true, minimized), (true, false));
            assert_eq!(pass(&mut app, &ctx, false, minimized), (false, false));
            assert!(ctx.has_requested_repaint(), "nothing would wake the window");
            finish.send(()).unwrap();
            wait_for_worker(&app);
            assert_eq!(pass(&mut app, &ctx, false, minimized), (false, true));
            assert_eq!(pass(&mut app, &ctx, true, minimized), (false, false));
        }
    }

    #[test]
    fn a_problem_while_closing_is_shown_before_the_window_goes() {
        #[derive(Clone, Copy, PartialEq)]
        enum Problem {
            Failed,
            Panicked,
            CaseLog,
        }
        for problem in [Problem::Failed, Problem::Panicked, Problem::CaseLog] {
            let ctx = egui::Context::default();
            let (finish, wait) = channel::<()>();
            let mut app = app_running(move |_, tx| {
                wait.recv_timeout(Duration::from_secs(20)).unwrap();
                assert!(problem != Problem::Panicked, "expected by this test");
                let result = if problem == Problem::CaseLog {
                    tx.send(Msg::Event(Event::Error {
                        path: None,
                        message: "case log: run_finished not recorded".into(),
                    }))
                    .unwrap();
                    Ok(RunSummary::default())
                } else {
                    Err("disk full".into())
                };
                tx.send(Msg::Done(result)).unwrap();
            });
            assert_eq!(pass(&mut app, &ctx, true, false), (true, false));
            finish.send(()).unwrap();
            wait_for_worker(&app);
            // Closed from the taskbar while minimized: the window comes back to show the problem.
            let asked = commands(&mut app, &ctx, false, true);
            assert!(asked.contains(&egui::ViewportCommand::Minimized(false)));
            assert!(!asked.contains(&egui::ViewportCommand::Close));
            assert_eq!(app.notice, None);
            match problem {
                Problem::Failed => assert_eq!(app.state.phase, Phase::Failed("disk full".into())),
                Problem::Panicked => assert_eq!(
                    app.state.phase,
                    Phase::Failed(app.state.catalog().label("worker_interrupted"))
                ),
                Problem::CaseLog => assert!(app.state.warnings[0].contains("case log")),
            }
            // Nothing is left to wait for: the next close goes through.
            assert_eq!(pass(&mut app, &ctx, true, false), (false, false));
        }
    }

    #[test]
    fn closing_during_an_operation_still_ends_its_audit_log() {
        if let Some(dir) = std::env::var_os(CLOSE_CHILD) {
            let dir = Path::new(&dir);
            let mut app = HashInvApp::new();
            let create = &mut app.state.create;
            create.out_dir = dir.join("out").display().to_string();
            create.wizard = Some(Wizard::NewRoot);
            create.root.ca_dir = dir.join("root").display().to_string();
            create.root.ca_id = "rakvor-root-test".into();
            create.root.subject = "C=CO,O=Rakvor Test,CN=Rakvor Test Root".into();
            create.root.key_type = rv_certcheck_core::certs::KeySpec::P256;
            create.root.key.password.buffer().push_str("Test-Pw-1");
            let again = &mut create.root.key.password_again;
            again.buffer().push_str("Test-Pw-1");
            let op = app.state.create_prepare();
            app.spawn_op(&egui::Context::default(), op, false);
            assert!(app.op_rx.is_some(), "{:?}", app.create_notice);
            close_the_process(app);
        }
        let log = audit_after_close("closing_during_an_operation_still_ends_its_audit_log", 16);
        assert!(log.iter().any(|a| a == "ca_created"), "{log:?}");
        assert_eq!(log.last().unwrap(), "run_finished", "{log:?}");
    }

    #[test]
    fn the_window_stays_until_the_operation_has_ended() {
        // The last one is a CA folder whose verification failed: exit code 3, without an `error`.
        for (ok, error, summary) in [
            (true, None, "done"),
            (false, Some("disk full".to_string()), ""),
            (false, None, "FAILED: chain broken"),
        ] {
            let ctx = egui::Context::default();
            let mut app = HashInvApp::new();
            // From an earlier run: it was already on screen, so it does not hold the window.
            app.state.fail("earlier".into());
            app.run_error = true;
            app.state.create.busy = true;
            let (tx, rx) = channel();
            app.op_rx = Some(rx);
            assert_eq!(pass(&mut app, &ctx, true, false), (true, false));
            let closing = Some(app.state.tr("closing"));
            assert_eq!(app.create_notice, closing);
            assert_eq!(app.trust_notice, closing);
            assert_eq!(pass(&mut app, &ctx, true, true), (true, false));
            let mut result = OpResult::default();
            result.outcome.ok = ok;
            result.outcome.error = error.clone();
            result.outcome.summary = vec![summary.into()];
            tx.send(result).unwrap();
            assert_eq!(pass(&mut app, &ctx, false, false), (false, ok));
            let shown = (!ok).then(|| error.unwrap_or(summary.into()));
            assert_eq!(app.create_notice, shown);
            assert_eq!(app.trust_notice, shown);
            assert_eq!(app.notice, None);
            // Nothing is left to wait for: the next close goes through.
            assert_eq!(pass(&mut app, &ctx, true, false), (false, false));
        }
    }

    #[test]
    fn an_operation_that_panicked_while_closing_is_shown() {
        let ctx = egui::Context::default();
        let mut app = HashInvApp::new();
        app.state.create.busy = true;
        let (tx, rx) = channel::<OpResult>();
        app.op_rx = Some(rx);
        assert_eq!(pass(&mut app, &ctx, true, false), (true, false));
        drop(tx);
        assert_eq!(pass(&mut app, &ctx, false, false), (false, false));
        let error = app.state.catalog().label("worker_interrupted");
        assert_eq!(app.create_notice, Some(error));
        assert!(!app.state.create.busy);
        assert_eq!(pass(&mut app, &ctx, true, false), (false, false));
    }

    #[test]
    fn only_an_error_of_the_run_itself_holds_the_window() {
        for (path, stays) in [(Some("bad.bin".to_string()), false), (None, true)] {
            let ctx = egui::Context::default();
            let (sent, received) = channel::<()>();
            let (finish, wait) = channel::<()>();
            let mut app = app_running(move |_, tx| {
                let message = "unreadable".into();
                tx.send(Msg::Event(Event::Error { path, message })).unwrap();
                sent.send(()).unwrap();
                wait.recv_timeout(Duration::from_secs(20)).unwrap();
                tx.send(Msg::Done(Ok(RunSummary::default()))).unwrap();
            });
            // An operation that failed earlier was already on screen.
            app.op_error = Some("earlier".into());
            received.recv_timeout(Duration::from_secs(20)).unwrap();
            // The error arrives before the window is closed.
            assert_eq!(pass(&mut app, &ctx, false, false), (false, false));
            assert_eq!(pass(&mut app, &ctx, true, false), (true, false));
            finish.send(()).unwrap();
            wait_for_worker(&app);
            assert_eq!(pass(&mut app, &ctx, false, false), (false, !stays));
            assert_eq!(app.notice, None);
        }
    }

    #[test]
    fn a_run_that_ended_before_does_not_hold_the_window() {
        for failed in [false, true] {
            let ctx = egui::Context::default();
            let mut app = app_running(move |_, tx| {
                let result = if failed {
                    Err("disk full".into())
                } else {
                    Ok(RunSummary::default())
                };
                tx.send(Msg::Done(result)).unwrap();
            });
            wait_for_worker(&app);
            assert_eq!(pass(&mut app, &ctx, false, false), (false, false));
            assert_eq!(pass(&mut app, &ctx, true, false), (false, false));
        }
    }

    fn launch(args: &[&str]) -> HashInvApp {
        HashInvApp::from_launch(parse_launch_args(args.iter().map(std::ffi::OsString::from)))
    }

    fn actions(app: &HashInvApp) -> Vec<&str> {
        app.state
            .ui
            .actions
            .iter()
            .map(|(a, _)| a.as_str())
            .collect()
    }

    #[test]
    fn drawing_the_form_wipes_secrets_typed_for_another_key() {
        let ctx = egui::Context::default();
        let draw = |app: &mut HashInvApp| {
            let mut out = ctx.run_ui(egui::RawInput::default(), |ui| app.draw(ui));
            out.textures_delta.clear();
        };
        let mut state = GuiState::default();
        state.tab = Tab::Create;
        let mut app = HashInvApp::from_state(state);
        app.state.create_set_wizard(Some(Wizard::NewRoot));
        app.state
            .create_set_key_mode(Wizard::NewRoot, KeyMode::Token);
        app.state.create.root.key.module = "a.dll".into();
        app.state.create.ca_entry = "A".into();
        draw(&mut app);
        app.state.create.root.key.pin.buffer().push_str("0000");
        app.state.create.crl.ca_secret.buffer().push_str("0000");
        draw(&mut app);
        assert!(!app.state.create.root.key.pin.is_empty());
        assert!(!app.state.create.crl.ca_secret.is_empty());
        app.state.create.root.key.module = "b.dll".into();
        app.state.create.ca_entry = "B".into();
        draw(&mut app);
        assert!(app.state.create.root.key.pin.is_empty());
        assert!(app.state.create.crl.ca_secret.is_empty());
    }

    #[test]
    fn launcher_case_dir_is_preset_and_audited() {
        let app = launch(&["--case-dir", "X", "a.crt"]);
        assert_eq!(app.state.case_dir, "X");
        assert_eq!(app.case_entry, "X");
        assert!(app.state.out_locked());
        let a = actions(&app);
        assert!(
            a.ends_with(&["ui_case_dir_from_launcher", "ui_case_dir_changed"]),
            "{a:?}"
        );
        assert!(app.notice.is_none());
    }

    #[test]
    fn case_dir_without_a_value_is_noted_and_ignored() {
        let app = launch(&["a.crt", "--case-dir"]);
        assert!(app.state.case_dir.is_empty());
        assert!(actions(&app).contains(&"ui_launch_argument_ignored"));
        assert!(
            app.notice
                .as_deref()
                .is_some_and(|n| n.contains("--case-dir"))
        );
    }
}

#[test]
fn sf_disconnect() {
    let mut app = HashInvApp::new();
    let (tx, rx) = channel();
    app.rx = Some(rx);
    tx.send(Msg::Event(Event::InputSkipped {
        count: 4,
        examples: vec!["skipped".into()],
    }))
    .unwrap();
    app.drain();
    assert!(app.rx.is_some());
    assert_eq!(app.state.warnings.len(), 1);
    drop(tx);
    app.op_rx = Some(channel().1);
    app.state.create.busy = true;
    app.drain();
    assert!(matches!(app.state.phase, Phase::Failed(_)));
    assert_eq!(app.state.create.last.as_ref().unwrap().exit_code, 1);
    assert!(app.rx.is_none() && app.op_rx.is_none() && !app.state.create.busy);
}

#[test]
fn sf_queued_final() {
    let mut app = HashInvApp::new();
    let (tx, rx) = channel();
    app.rx = Some(rx);
    tx.send(Msg::Event(Event::Error {
        path: None,
        message: "queued".into(),
    }))
    .unwrap();
    tx.send(Msg::Done(Ok(Default::default()))).unwrap();
    drop(tx);
    let (tx, rx) = channel();
    app.op_rx = Some(rx);
    tx.send(OpResult::default()).unwrap();
    drop(tx);
    app.drain();
    assert_eq!(app.state.warnings.len(), 1);
    assert!(!matches!(app.state.phase, Phase::Failed(_)));
    assert_eq!(app.state.create.last.unwrap().exit_code, 0);
}
