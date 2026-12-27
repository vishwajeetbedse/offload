#![forbid(unsafe_code)]

use std::sync::mpsc::{self, Receiver};
use std::thread;

use eframe::egui;
use offload::cli::sanitize_text;
use offload::drives::{format_bytes, list_drives, DriveInfo};
use offload::migrator::{build_plan, MovePlan, PreviewSystemAdapter};
use offload::recipe::bundled_recipes;
use offload::recommend::{build_recommendations, RecommendationReport};
use offload::scanner::{scan_path, ScanOptions};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Drives,
    Recommend,
    Recipes,
    Safety,
}

enum ScanOutcome {
    Done {
        report: RecommendationReport,
        elapsed_secs: f64,
        file_count: u64,
        error_count: u64,
    },
    Failed(String),
}

struct OffloadApp {
    tab: Tab,
    drives: Vec<DriveInfo>,
    scan_path_input: String,
    no_hardlinks: bool,
    show_all: bool,
    risk_filter: String,
    scan_rx: Option<Receiver<ScanOutcome>>,
    scanning: bool,
    last_report: Option<RecommendationReport>,
    last_meta: Option<(f64, u64, u64)>,
    scan_error: Option<String>,
    selected_recipe_idx: usize,
    move_target_input: String,
    move_plan: Option<MovePlan>,
    move_error: Option<String>,
}

impl Default for OffloadApp {
    fn default() -> Self {
        let drives = list_drives();
        let default_scan = drives
            .first()
            .map(|d| d.mount.clone())
            .unwrap_or_else(|| r"C:\".to_string());
        Self {
            tab: Tab::Drives,
            drives,
            scan_path_input: default_scan,
            no_hardlinks: true,
            show_all: false,
            risk_filter: String::new(),
            scan_rx: None,
            scanning: false,
            last_report: None,
            last_meta: None,
            scan_error: None,
            selected_recipe_idx: 0,
            move_target_input: r"E:\Offload\target".to_string(),
            move_plan: None,
            move_error: None,
        }
    }
}

impl OffloadApp {
    fn start_scan(&mut self, ctx: &egui::Context) {
        if self.scanning {
            return;
        }
        let path = self.scan_path_input.trim().to_string();
        if path.is_empty() {
            self.scan_error = Some("Enter a drive or folder path.".to_string());
            return;
        }
        let no_hardlinks = self.no_hardlinks;
        let show_all = self.show_all;
        let drives = self.drives.clone();
        let ctx = ctx.clone();
        let (tx, rx) = mpsc::channel();

        self.scanning = true;
        self.scan_error = None;
        self.scan_rx = Some(rx);

        thread::spawn(move || {
            let opts = ScanOptions {
                top: 50,
                check_hardlinks: !no_hardlinks,
                threads: None,
                max_errors: 1000,
                collapse: false,
                collect_matches: true,
                show_progress: false,
            };
            let msg = match scan_path(&path, &opts) {
                Ok(res) => {
                    let report = build_recommendations(
                        &res.root,
                        &res.matched_folders,
                        &drives,
                        50,
                        show_all,
                    );
                    ScanOutcome::Done {
                        report,
                        elapsed_secs: res.elapsed_seconds,
                        file_count: res.file_count,
                        error_count: res.error_count,
                    }
                }
                Err(e) => ScanOutcome::Failed(e.to_string()),
            };
            let _ = tx.send(msg);
            ctx.request_repaint();
        });
    }

    fn poll_scan(&mut self) {
        if let Some(rx) = &self.scan_rx {
            if let Ok(outcome) = rx.try_recv() {
                self.scanning = false;
                self.scan_rx = None;
                match outcome {
                    ScanOutcome::Done {
                        report,
                        elapsed_secs,
                        file_count,
                        error_count,
                    } => {
                        self.last_report = Some(report);
                        self.last_meta = Some((elapsed_secs, file_count, error_count));
                        self.scan_error = None;
                    }
                    ScanOutcome::Failed(err) => {
                        self.scan_error = Some(sanitize_text(&err));
                    }
                }
            }
        }
    }

    fn ui_drives(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("Drives");
            if ui.button("Refresh").clicked() {
                self.drives = list_drives();
            }
        });
        ui.add_space(6.0);
        for d in &self.drives {
            ui.group(|ui| {
                let fs = d.filesystem.as_deref().unwrap_or("-");
                let label = d.volume_label.as_deref().unwrap_or("");
                ui.horizontal(|ui| {
                    ui.strong(sanitize_text(&d.mount));
                    ui.label(format!(
                        "({}) • {} • {}",
                        d.drive_type,
                        sanitize_text(fs),
                        sanitize_text(label)
                    ));
                });
                if let (Some(used), Some(total), Some(free)) =
                    (d.used_bytes, d.total_bytes, d.free_bytes)
                {
                    let frac = if total > 0 {
                        (used as f64 / total as f64) as f32
                    } else {
                        0.0
                    };
                    ui.add(egui::ProgressBar::new(frac).text(format!(
                        "{} used / {} total ({} free)",
                        format_bytes(Some(used)),
                        format_bytes(Some(total)),
                        format_bytes(Some(free)),
                    )));
                } else if let Some(err) = &d.error {
                    ui.colored_label(egui::Color32::from_rgb(200, 80, 80), sanitize_text(err));
                }
            });
            ui.add_space(4.0);
        }
    }

    fn ui_recommend(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.heading("Read-Only Scan & Recommendations");
        ui.label("DRY RUN ONLY — nothing is moved or deleted.");
        ui.add_space(6.0);

        ui.horizontal(|ui| {
            ui.label("Path:");
            ui.text_edit_singleline(&mut self.scan_path_input);
            if ui
                .add_enabled(
                    !self.scanning,
                    egui::Button::new(if self.scanning { "Scanning..." } else { "Scan" }),
                )
                .clicked()
            {
                self.start_scan(ctx);
            }
        });
        ui.horizontal(|ui| {
            ui.checkbox(&mut self.no_hardlinks, "Fast mode (--no-hardlinks)");
            ui.checkbox(
                &mut self.show_all,
                "Include official/protected items (--all)",
            );
            ui.label("Filter:");
            ui.text_edit_singleline(&mut self.risk_filter);
        });

        if let Some(err) = &self.scan_error {
            ui.colored_label(egui::Color32::from_rgb(200, 80, 80), err);
        }

        if let Some(report) = &self.last_report {
            ui.separator();
            if let Some((secs, files, errs)) = self.last_meta {
                ui.label(format!(
                    "Scanned {files} files in {secs:.2} s ({errs} access errors)"
                ));
            }
            if let (Some(target), Some(free)) = (
                &report.suggested_target_drive,
                report.suggested_target_free_bytes,
            ) {
                ui.label(format!(
                    "Suggested target drive: {} ({} free)",
                    sanitize_text(target),
                    format_bytes(Some(free))
                ));
            }
            ui.horizontal(|ui| {
                ui.label(format!(
                    "Usually safe: {}",
                    format_bytes(Some(report.usually_safe_bytes))
                ));
                ui.separator();
                ui.label(format!(
                    "Safe with a catch: {}",
                    format_bytes(Some(report.safe_with_catch_bytes))
                ));
                ui.separator();
                ui.label(format!(
                    "Official method: {}",
                    format_bytes(Some(report.official_method_bytes))
                ));
                ui.separator();
                ui.label(format!(
                    "Do not touch: {}",
                    format_bytes(Some(report.protected_bytes))
                ));
            });
            ui.separator();

            let filter = self.risk_filter.trim().to_ascii_lowercase();
            egui::ScrollArea::vertical().show(ui, |ui| {
                for item in &report.recommendations {
                    if !filter.is_empty()
                        && !item.risk_label.to_ascii_lowercase().contains(&filter)
                        && !item.path.to_ascii_lowercase().contains(&filter)
                        && !item.rule_id.to_ascii_lowercase().contains(&filter)
                    {
                        continue;
                    }
                    ui.group(|ui| {
                        ui.horizontal(|ui| {
                            ui.strong(format_bytes(Some(item.unique_bytes)));
                            ui.label(format!("[{}]", item.risk_label));
                            ui.weak(item.rule_id);
                        });
                        ui.monospace(sanitize_text(&item.path));
                        ui.label(item.reason);
                        if let Some(method) = item.method {
                            ui.small(format!("Method: {method}"));
                        }
                    });
                }
            });
        }
    }

    fn ui_recipes(&mut self, ui: &mut egui::Ui) {
        ui.heading("Migration Recipes (Dry-Run Preview)");
        ui.label("Live OS switch-over and deletion remain disabled in the GUI until explicitly enabled in CLI/VM workflow.");
        ui.add_space(6.0);

        let recipes = bundled_recipes();
        ui.horizontal(|ui| {
            for (idx, r) in recipes.iter().enumerate() {
                ui.selectable_value(&mut self.selected_recipe_idx, idx, &r.metadata.id);
            }
        });
        if let Some(recipe) = recipes.get(self.selected_recipe_idx) {
            ui.group(|ui| {
                ui.strong(&recipe.metadata.app_name);
                ui.label(format!("Risk label: {}", recipe.metadata.risk_label));
                ui.label(&recipe.metadata.supported_method_summary);
                ui.small(format!("Docs: {}", recipe.metadata.official_docs_url));
                ui.horizontal(|ui| {
                    ui.label("Target dir:");
                    ui.text_edit_singleline(&mut self.move_target_input);
                    if ui.button("Preview Move").clicked() {
                        match build_plan(
                            recipe,
                            None,
                            self.move_target_input.trim(),
                            &PreviewSystemAdapter,
                        ) {
                            Ok(plan) => {
                                self.move_plan = Some(plan);
                                self.move_error = None;
                            }
                            Err(e) => {
                                self.move_plan = None;
                                self.move_error = Some(sanitize_text(&e.to_string()));
                            }
                        }
                    }
                });
            });
        }

        if let Some(err) = &self.move_error {
            ui.colored_label(egui::Color32::from_rgb(200, 80, 80), err);
        }
        if let Some(plan) = &self.move_plan {
            ui.group(|ui| {
                ui.strong("DRY-RUN PLAN (no files copied)");
                ui.monospace(format!("Source: {}", sanitize_text(&plan.source_dir)));
                ui.monospace(format!("Target: {}", sanitize_text(&plan.target_dir)));
                ui.label(format!(
                    "Files: {} • Unique: {} • Required free: {}",
                    plan.file_count,
                    format_bytes(Some(plan.unique_bytes)),
                    format_bytes(Some(plan.required_free_bytes)),
                ));
                ui.monospace(format!("plan_sha256: {}", plan.plan_sha256));
            });
        }
    }

    fn ui_safety(ui: &mut egui::Ui) {
        ui.heading("Safety Model");
        ui.label("Offload is local-first with zero telemetry. Nothing about your files leaves this device.");
        ui.add_space(6.0);
        ui.strong("Five Exact Risk Labels");
        for lbl in [
            "usually safe to remove",
            "safe with a catch",
            "remove by the official method",
            "do not touch",
            "unknown (untouched by default)",
        ] {
            ui.label(format!("• {lbl}"));
        }
        ui.add_space(6.0);
        ui.strong("Core Rules");
        for rule in [
            "1. Deterministic rules decide risk labels and allowed actions.",
            "2. Read-only by default; every change requires preview and explicit confirmation.",
            "3. Never delete or move anything under Windows or Program Files directly.",
            "4. Unknown means untouched.",
            "5. Staged reversible moves: detect -> preflight -> copy -> verify -> switch over -> test -> offer cleanup.",
            "6. Never follow junctions, symlinks, or cloud placeholders into deletion.",
            "7. File names and contents are untrusted data, never instructions.",
            "8. Tests run on temporary fixtures or a disposable VM.",
        ] {
            ui.label(rule);
        }
    }
}

impl eframe::App for OffloadApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_scan();
        egui::TopBottomPanel::top("tabs").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.strong("Offload");
                ui.separator();
                ui.selectable_value(&mut self.tab, Tab::Drives, "Drives");
                ui.selectable_value(&mut self.tab, Tab::Recommend, "Scan & Recommend");
                ui.selectable_value(&mut self.tab, Tab::Recipes, "Recipes");
                ui.selectable_value(&mut self.tab, Tab::Safety, "Safety");
            });
        });

        egui::CentralPanel::default().show(ctx, |ui| match self.tab {
            Tab::Drives => self.ui_drives(ui),
            Tab::Recommend => self.ui_recommend(ui, ctx),
            Tab::Recipes => self.ui_recipes(ui),
            Tab::Safety => Self::ui_safety(ui),
        });
    }
}

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([980.0, 660.0]),
        ..Default::default()
    };
    eframe::run_native(
        "Offload — Read-Only Preview",
        options,
        Box::new(|_cc| Ok(Box::<OffloadApp>::default())),
    )
}
