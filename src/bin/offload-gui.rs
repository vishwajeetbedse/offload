#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::HashSet;
use std::sync::mpsc::{self, Receiver};
use std::thread;

use eframe::egui::{
    self, Align, Color32, FontId, Frame, Layout, Margin, Pos2, Rect, RichText, Rounding, Stroke,
    Vec2,
};
use offload::cli::sanitize_text;
use offload::drives::{format_bytes, list_drives, DriveInfo};
use offload::migrator::{build_plan, MovePlan, PreviewSystemAdapter};
use offload::recipe::bundled_recipes;
use offload::recommend::{build_recommendations, RecommendationReport};
use offload::rules::Classifier;
use offload::scanner::{scan_path, ScanOptions, TreeNode};

// Original "Slate & Steel" palette — crisp, restrained Windows utility aesthetic.
const BG_WINDOW: Color32 = Color32::from_rgb(244, 246, 249); // #F4F6F9
const BG_SURFACE: Color32 = Color32::from_rgb(255, 255, 255); // #FFFFFF
const BG_ROW_ALT: Color32 = Color32::from_rgb(248, 250, 252); // #F8FAFC
const BG_SELECTED: Color32 = Color32::from_rgb(230, 238, 247); // #E6EEF7
const BG_HEADER: Color32 = Color32::from_rgb(238, 242, 246); // #EEF2F6
const BG_SIDEBAR: Color32 = Color32::from_rgb(240, 243, 247); // #F0F3F7
const BORDER: Color32 = Color32::from_rgb(220, 226, 234); // #DCE2EA
const INK_PRIMARY: Color32 = Color32::from_rgb(24, 34, 48); // #182230
const INK_SECONDARY: Color32 = Color32::from_rgb(82, 96, 113); // #526071
const INK_MUTED: Color32 = Color32::from_rgb(123, 135, 148); // #7B8794
const ACCENT: Color32 = Color32::from_rgb(31, 95, 139); // #1F5F8B (Steel Blue)
const ACCENT_SOFT: Color32 = Color32::from_rgb(218, 232, 244); // #DAE8F4
const BAR_TRACK: Color32 = Color32::from_rgb(233, 238, 244); // #E9EEF4
const WARN_HIGH: Color32 = Color32::from_rgb(158, 58, 58); // #9E3A3A

fn risk_colors(label: &str) -> (Color32, Color32) {
    match label {
        "usually safe to remove" => (
            Color32::from_rgb(230, 242, 238),
            Color32::from_rgb(26, 99, 76),
        ),
        "safe with a catch" => (
            Color32::from_rgb(251, 242, 225),
            Color32::from_rgb(138, 90, 16),
        ),
        "remove by the official method" => (
            Color32::from_rgb(232, 239, 247),
            Color32::from_rgb(31, 79, 122),
        ),
        "do not touch" => (
            Color32::from_rgb(247, 232, 232),
            Color32::from_rgb(139, 38, 38),
        ),
        _ => (
            Color32::from_rgb(237, 240, 244),
            Color32::from_rgb(74, 85, 99),
        ),
    }
}

fn format_count(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

fn draw_folder_glyph(painter: &egui::Painter, rect: Rect, color: Color32) {
    let w = rect.width();
    let h = rect.height();
    let x = rect.left();
    let y = rect.top();
    let tab = Rect::from_min_max(
        Pos2::new(x, y + h * 0.14),
        Pos2::new(x + w * 0.44, y + h * 0.40),
    );
    let body = Rect::from_min_max(Pos2::new(x, y + h * 0.28), Pos2::new(x + w, y + h * 0.88));
    painter.rect_filled(tab, Rounding::ZERO, color);
    painter.rect_filled(body, Rounding::ZERO, color);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Tree,
    Recommendations,
    Recipes,
    Safety,
}

#[derive(Debug, Clone)]
struct ScanSnapshot {
    root: String,
    elapsed_secs: f64,
    file_count: u64,
    dir_count: u64,
    logical_bytes: u64,
    unique_bytes: u64,
    cloud_placeholder_count: u64,
    hardlink_saved_bytes: u64,
    error_count: u64,
    tree_nodes: Vec<TreeNode>,
    report: RecommendationReport,
}

enum ScanOutcome {
    Done(Box<ScanSnapshot>),
    Failed(String),
}

struct OffloadApp {
    tab: Tab,
    drives: Vec<DriveInfo>,
    scan_path_input: String,
    no_hardlinks: bool,
    show_all: bool,
    tree_filter: String,
    rec_filter: String,
    visible_rows: Vec<(usize, usize)>,
    rows_dirty: bool,
    scan_rx: Option<Receiver<ScanOutcome>>,
    scanning: bool,
    snapshot: Option<ScanSnapshot>,
    expanded: HashSet<usize>,
    selected_node: Option<usize>,
    selected_rec: Option<usize>,
    scan_error: Option<String>,
    selected_recipe_idx: usize,
    move_target_input: String,
    move_plan: Option<MovePlan>,
    move_error: Option<String>,
    classifier: Classifier,
    status_toast: Option<String>,
}

impl Default for OffloadApp {
    fn default() -> Self {
        let drives = list_drives();
        let default_scan = drives
            .first()
            .map(|d| d.mount.clone())
            .unwrap_or_else(|| r"C:\".to_string());
        let default_target = drives
            .iter()
            .find(|d| {
                d.drive_type == "fixed"
                    && d.filesystem
                        .as_deref()
                        .is_some_and(|fs| fs.eq_ignore_ascii_case("NTFS"))
                    && !d.mount.eq_ignore_ascii_case(&default_scan)
            })
            .map(|d| format!("{}Offload\\target", d.mount))
            .unwrap_or_else(|| r"C:\Offload-target".to_string());
        Self {
            tab: Tab::Tree,
            drives,
            scan_path_input: default_scan,
            no_hardlinks: true,
            show_all: false,
            tree_filter: String::new(),
            rec_filter: String::new(),
            visible_rows: Vec::new(),
            rows_dirty: true,
            scan_rx: None,
            scanning: false,
            snapshot: None,
            expanded: HashSet::new(),
            selected_node: None,
            selected_rec: None,
            scan_error: None,
            selected_recipe_idx: 0,
            move_target_input: default_target,
            move_plan: None,
            move_error: None,
            classifier: Classifier::from_env(),
            status_toast: None,
        }
    }
}

impl OffloadApp {
    fn configure_theme(ctx: &egui::Context) {
        let mut visuals = egui::Visuals::light();
        visuals.window_fill = BG_WINDOW;
        visuals.panel_fill = BG_SURFACE;
        visuals.extreme_bg_color = BG_SURFACE;
        visuals.faint_bg_color = BG_ROW_ALT;
        visuals.override_text_color = Some(INK_PRIMARY);
        visuals.selection.bg_fill = ACCENT_SOFT;
        visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT);
        visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER);
        visuals.widgets.inactive.bg_fill = BG_SURFACE;
        visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
        visuals.widgets.inactive.rounding = Rounding::ZERO;
        visuals.widgets.hovered.bg_fill = BG_HEADER;
        visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, ACCENT);
        visuals.widgets.hovered.rounding = Rounding::ZERO;
        visuals.widgets.active.bg_fill = ACCENT_SOFT;
        visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, ACCENT);
        visuals.widgets.active.rounding = Rounding::ZERO;
        visuals.widgets.noninteractive.rounding = Rounding::ZERO;
        visuals.widgets.open.rounding = Rounding::ZERO;
        visuals.window_rounding = Rounding::ZERO;
        visuals.menu_rounding = Rounding::ZERO;
        ctx.set_visuals(visuals);

        // Prefer crisp native Windows UI fonts when present; keep embedded fallbacks.
        let mut fonts = egui::FontDefinitions::default();
        if let Ok(bytes) = std::fs::read(r"C:\Windows\Fonts\segoeui.ttf") {
            fonts
                .font_data
                .insert("segoe_ui".to_owned(), egui::FontData::from_owned(bytes));
            fonts
                .families
                .entry(egui::FontFamily::Proportional)
                .or_default()
                .insert(0, "segoe_ui".to_owned());
        }
        if let Ok(bytes) = std::fs::read(r"C:\Windows\Fonts\consola.ttf") {
            fonts
                .font_data
                .insert("consolas".to_owned(), egui::FontData::from_owned(bytes));
            fonts
                .families
                .entry(egui::FontFamily::Monospace)
                .or_default()
                .insert(0, "consolas".to_owned());
        }
        ctx.set_fonts(fonts);

        let mut style = (*ctx.style()).clone();
        style.spacing.item_spacing = Vec2::new(8.0, 5.0);
        style.spacing.button_padding = Vec2::new(10.0, 4.0);
        ctx.set_style(style);
    }

    fn start_scan(&mut self, ctx: &egui::Context) {
        if self.scanning {
            return;
        }
        let path = self.scan_path_input.trim().to_string();
        if path.is_empty() {
            self.scan_error = Some("Enter a drive or folder path to scan.".to_string());
            return;
        }
        self.drives = list_drives();
        let no_hardlinks = self.no_hardlinks;
        let show_all = self.show_all;
        let drives = self.drives.clone();
        let ctx = ctx.clone();
        let (tx, rx) = mpsc::channel();

        self.scanning = true;
        self.scan_error = None;
        self.status_toast = None;
        self.scan_rx = Some(rx);

        thread::spawn(move || {
            let opts = ScanOptions {
                top: 100,
                check_hardlinks: !no_hardlinks,
                threads: None,
                max_errors: 1000,
                collapse: false,
                collect_matches: true,
                collect_tree: true,
                show_progress: false,
            };
            let msg = match scan_path(&path, &opts) {
                Ok(res) => {
                    let report = build_recommendations(
                        &res.root,
                        &res.matched_folders,
                        &drives,
                        100,
                        show_all,
                    );
                    ScanOutcome::Done(Box::new(ScanSnapshot {
                        root: res.root,
                        elapsed_secs: res.elapsed_seconds,
                        file_count: res.file_count,
                        dir_count: res.dir_count,
                        logical_bytes: res.logical_bytes,
                        unique_bytes: res.unique_bytes,
                        cloud_placeholder_count: res.cloud_placeholder_count,
                        hardlink_saved_bytes: res.hardlink_saved_bytes,
                        error_count: res.error_count,
                        tree_nodes: res.tree_nodes,
                        report,
                    }))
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
                    ScanOutcome::Done(snap) => {
                        self.expanded.clear();
                        if !snap.tree_nodes.is_empty() {
                            self.expanded.insert(0);
                            self.selected_node = Some(0);
                        } else {
                            self.selected_node = None;
                        }
                        self.selected_rec = None;
                        self.snapshot = Some(*snap);
                        self.rows_dirty = true;
                        self.scan_error = None;
                    }
                    ScanOutcome::Failed(err) => {
                        self.scan_error = Some(sanitize_text(&err));
                    }
                }
            }
        }
    }

    fn collect_visible_rows(
        nodes: &[TreeNode],
        expanded: &HashSet<usize>,
        filter: &str,
    ) -> Vec<(usize, usize)> {
        if nodes.is_empty() {
            return Vec::new();
        }
        let needle = filter.trim().to_ascii_lowercase();
        if needle.is_empty() {
            let mut rows = Vec::new();
            let mut stack: Vec<(usize, usize)> = vec![(0, 0)];
            while let Some((id, depth)) = stack.pop() {
                let Some(node) = nodes.get(id) else {
                    continue;
                };
                rows.push((id, depth));
                if expanded.contains(&id) {
                    for &child in node.children.iter().rev() {
                        stack.push((child, depth + 1));
                    }
                }
            }
            return rows;
        }

        // Full-depth filter: keep every matching node plus its ancestor chain.
        let mut include = vec![false; nodes.len()];
        include[0] = true;
        for (i, node) in nodes.iter().enumerate() {
            if node.name.to_ascii_lowercase().contains(&needle)
                || node.risk_label.to_ascii_lowercase().contains(&needle)
            {
                let mut cur = Some(i);
                while let Some(idx) = cur {
                    if include[idx] {
                        break;
                    }
                    include[idx] = true;
                    cur = nodes.get(idx).and_then(|n| n.parent);
                }
            }
        }
        let mut rows = Vec::new();
        let mut stack: Vec<(usize, usize)> = vec![(0, 0)];
        while let Some((id, depth)) = stack.pop() {
            if !include.get(id).copied().unwrap_or(false) {
                continue;
            }
            rows.push((id, depth));
            if let Some(node) = nodes.get(id) {
                for &child in node.children.iter().rev() {
                    if include.get(child).copied().unwrap_or(false) {
                        stack.push((child, depth + 1));
                    }
                }
            }
        }
        rows
    }

    fn ensure_visible_rows(&mut self) {
        if !self.rows_dirty {
            return;
        }
        self.visible_rows = if let Some(snap) = &self.snapshot {
            Self::collect_visible_rows(&snap.tree_nodes, &self.expanded, &self.tree_filter)
        } else {
            Vec::new()
        };
        self.rows_dirty = false;
    }

    fn ui_toolbar(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("toolbar")
            .exact_height(46.0)
            .frame(
                Frame::none()
                    .fill(BG_SURFACE)
                    .inner_margin(Margin::symmetric(12.0, 8.0))
                    .stroke(Stroke::new(1.0_f32, BORDER)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    ui.label(
                        RichText::new("OFFLOAD")
                            .font(FontId::proportional(15.0))
                            .strong()
                            .color(INK_PRIMARY),
                    );
                    ui.add_space(6.0);
                    ui.separator();
                    ui.add_space(4.0);

                    // Path input + Scan button
                    let input_w = (ui.available_width() - 480.0).clamp(130.0, 380.0);
                    ui.add_sized(
                        [input_w, 25.0],
                        egui::TextEdit::singleline(&mut self.scan_path_input)
                            .hint_text("Drive or directory path"),
                    );
                    let btn_label = if self.scanning { "Scanning..." } else { "Scan" };
                    let scan_btn =
                        egui::Button::new(RichText::new(btn_label).color(Color32::WHITE))
                            .fill(if self.scanning { INK_MUTED } else { ACCENT })
                            .stroke(Stroke::NONE)
                            .min_size(Vec2::new(64.0, 25.0));
                    if ui.add_enabled(!self.scanning, scan_btn).clicked() {
                        self.start_scan(ctx);
                    }

                    ui.add_space(4.0);
                    ui.separator();
                    ui.add_space(2.0);

                    for (tab, label) in [
                        (Tab::Tree, "Tree"),
                        (Tab::Recommendations, "Recommendations"),
                        (Tab::Recipes, "Recipes"),
                        (Tab::Safety, "Safety"),
                    ] {
                        let active = self.tab == tab;
                        let resp = ui.selectable_label(
                            active,
                            RichText::new(label)
                                .size(13.0)
                                .color(if active { ACCENT } else { INK_SECONDARY })
                                .strong(),
                        );
                        if resp.clicked() {
                            self.tab = tab;
                        }
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        Frame::none()
                            .fill(ACCENT_SOFT)
                            .stroke(Stroke::new(1.0_f32, Color32::from_rgb(176, 202, 224)))
                            .rounding(Rounding::ZERO)
                            .inner_margin(Margin::symmetric(7.0, 2.0))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new("READ-ONLY").size(11.0).strong().color(ACCENT),
                                );
                            });
                    });
                });
            });
    }

    fn ui_sidebar(&mut self, ctx: &egui::Context) {
        egui::SidePanel::left("drive_sidebar")
            .exact_width(240.0)
            .resizable(false)
            .frame(
                Frame::none()
                    .fill(BG_SIDEBAR)
                    .inner_margin(Margin::symmetric(12.0, 12.0))
                    .stroke(Stroke::new(1.0_f32, BORDER)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("DRIVES")
                            .size(11.0)
                            .strong()
                            .color(INK_SECONDARY),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.small_button("Refresh").clicked() {
                            self.drives = list_drives();
                        }
                    });
                });
                ui.add_space(6.0);

                let drives = self.drives.clone();
                for d in &drives {
                    let selected = self.scan_path_input.trim().eq_ignore_ascii_case(&d.mount);
                    let fill = if selected { BG_SELECTED } else { BG_SURFACE };
                    let stroke = if selected {
                        Stroke::new(1.0_f32, ACCENT)
                    } else {
                        Stroke::new(1.0_f32, BORDER)
                    };
                    let frame_resp = Frame::none()
                        .fill(fill)
                        .stroke(stroke)
                        .rounding(Rounding::ZERO)
                        .inner_margin(Margin::symmetric(10.0, 8.0))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(sanitize_text(&d.mount))
                                        .strong()
                                        .color(INK_PRIMARY),
                                );
                                let lbl = d.volume_label.as_deref().unwrap_or("");
                                if !lbl.is_empty() {
                                    ui.label(
                                        RichText::new(sanitize_text(lbl))
                                            .size(12.0)
                                            .color(INK_SECONDARY),
                                    );
                                }
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(
                                        RichText::new(sanitize_text(
                                            d.filesystem.as_deref().unwrap_or("-"),
                                        ))
                                        .size(11.0)
                                        .color(INK_MUTED),
                                    );
                                });
                            });
                            if let (Some(used), Some(total), Some(free)) =
                                (d.used_bytes, d.total_bytes, d.free_bytes)
                            {
                                let frac = if total > 0 {
                                    (used as f64 / total as f64).clamp(0.0, 1.0) as f32
                                } else {
                                    0.0
                                };
                                let bar_color = if frac >= 0.85 { WARN_HIGH } else { ACCENT };
                                let (bar_rect, _) = ui.allocate_exact_size(
                                    Vec2::new(ui.available_width(), 6.0),
                                    egui::Sense::hover(),
                                );
                                ui.painter()
                                    .rect_filled(bar_rect, Rounding::ZERO, BAR_TRACK);
                                let fill_rect = Rect::from_min_size(
                                    bar_rect.min,
                                    Vec2::new(bar_rect.width() * frac, bar_rect.height()),
                                );
                                ui.painter()
                                    .rect_filled(fill_rect, Rounding::ZERO, bar_color);
                                ui.add_space(2.0);
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(format!(
                                            "{} / {}",
                                            format_bytes(Some(used)),
                                            format_bytes(Some(total))
                                        ))
                                        .size(11.0)
                                        .color(INK_SECONDARY),
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        ui.label(
                                            RichText::new(format!(
                                                "{} free",
                                                format_bytes(Some(free))
                                            ))
                                            .size(11.0)
                                            .color(
                                                if frac >= 0.85 { WARN_HIGH } else { INK_MUTED },
                                            ),
                                        );
                                    });
                                });
                            } else if let Some(err) = &d.error {
                                ui.label(
                                    RichText::new(sanitize_text(err))
                                        .size(11.0)
                                        .color(WARN_HIGH),
                                );
                            }
                        });
                    if frame_resp.response.interact(egui::Sense::click()).clicked() {
                        self.scan_path_input = d.mount.clone();
                    }
                    ui.add_space(6.0);
                }

                ui.add_space(8.0);
                ui.separator();
                ui.add_space(6.0);
                ui.label(
                    RichText::new("SCAN OPTIONS")
                        .size(11.0)
                        .strong()
                        .color(INK_SECONDARY),
                );
                ui.checkbox(&mut self.no_hardlinks, "Fast mode (skip hard-link check)");
                ui.checkbox(&mut self.show_all, "Show protected/official items");

                if let Some(snap) = &self.snapshot {
                    ui.add_space(10.0);
                    ui.separator();
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("SUMMARY")
                            .size(11.0)
                            .strong()
                            .color(INK_SECONDARY),
                    );
                    for (k, v) in [
                        ("Files", format_count(snap.file_count)),
                        ("Folders", format_count(snap.dir_count)),
                        ("Unique", format_bytes(Some(snap.unique_bytes))),
                        ("Logical", format_bytes(Some(snap.logical_bytes))),
                        (
                            "Hard-link saved",
                            format_bytes(Some(snap.hardlink_saved_bytes)),
                        ),
                        ("Cloud stubs", format_count(snap.cloud_placeholder_count)),
                        ("Access errors", format_count(snap.error_count)),
                        ("Elapsed", format!("{:.2} s", snap.elapsed_secs)),
                    ] {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(k).size(12.0).color(INK_SECONDARY));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(
                                    RichText::new(v).size(12.0).monospace().color(INK_PRIMARY),
                                );
                            });
                        });
                    }
                }
            });
    }

    fn ui_statusbar(&self, ctx: &egui::Context) {
        egui::TopBottomPanel::bottom("statusbar")
            .exact_height(26.0)
            .frame(
                Frame::none()
                    .fill(BG_HEADER)
                    .inner_margin(Margin::symmetric(12.0, 4.0))
                    .stroke(Stroke::new(1.0_f32, BORDER)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    let msg = if self.scanning {
                        format!("Scanning {}...", sanitize_text(&self.scan_path_input))
                    } else if let Some(toast) = &self.status_toast {
                        toast.clone()
                    } else if let Some(snap) = &self.snapshot {
                        format!(
                            "Ready  •  {}  •  {} files in {:.2} s",
                            sanitize_text(&snap.root),
                            format_count(snap.file_count),
                            snap.elapsed_secs
                        )
                    } else {
                        "Ready. Select a drive or folder and click Scan.".to_string()
                    };
                    ui.label(RichText::new(msg).size(12.0).color(INK_SECONDARY));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(concat!(
                                "v",
                                env!("CARGO_PKG_VERSION"),
                                "  •  Local-first  •  Zero telemetry"
                            ))
                            .size(11.0)
                            .color(INK_MUTED),
                        );
                    });
                });
            });
    }

    fn ui_tree_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Directory Tree")
                    .strong()
                    .size(14.0)
                    .color(INK_PRIMARY),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let filter_resp = ui.add_sized(
                    [210.0, 22.0],
                    egui::TextEdit::singleline(&mut self.tree_filter)
                        .hint_text("Filter folder or risk label..."),
                );
                if filter_resp.changed() {
                    self.rows_dirty = true;
                }
                if ui.small_button("Collapse all").clicked() {
                    self.expanded.clear();
                    self.expanded.insert(0);
                    self.rows_dirty = true;
                }
                if ui.small_button("Expand top").clicked() {
                    if let Some(snap) = &self.snapshot {
                        self.expanded.insert(0);
                        if let Some(root) = snap.tree_nodes.first() {
                            for &c in &root.children {
                                self.expanded.insert(c);
                            }
                        }
                        self.rows_dirty = true;
                    }
                }
            });
        });
        ui.add_space(4.0);

        if let Some(err) = &self.scan_error {
            ui.colored_label(WARN_HIGH, err);
        }

        if self.snapshot.is_none() {
            Frame::none()
                .fill(BG_ROW_ALT)
                .stroke(Stroke::new(1.0_f32, BORDER))
                .rounding(Rounding::ZERO)
                .inner_margin(Margin::same(24.0))
                .show(ui, |ui| {
                    ui.vertical_centered(|ui| {
                        ui.label(
                            RichText::new("No scan loaded")
                                .strong()
                                .color(INK_PRIMARY),
                        );
                        ui.label(
                            RichText::new(
                                "Choose a drive on the left or enter a path above, then click Scan.",
                            )
                            .color(INK_SECONDARY),
                        );
                    });
                });
            return;
        };

        self.ensure_visible_rows();
        let Some(snap) = self.snapshot.as_ref() else {
            return;
        };

        // Column widths + horizontal scroll safety at minimum window width.
        let avail_w = ui.available_width();
        let col_size = 96.0;
        let col_pct = 128.0;
        let col_files = 78.0;
        let col_dirs = 66.0;
        let col_risk = 188.0;
        let fixed_w = col_size + col_pct + col_files + col_dirs + col_risk + 24.0;
        let col_name = (avail_w - fixed_w).max(200.0);
        let table_w = col_name + fixed_w;

        let row_h = 25.0;
        let inspector_reserve = 88.0;
        let table_h = (ui.available_height() - inspector_reserve).max(160.0);

        let mut toggle_id: Option<usize> = None;
        let mut clicked_id: Option<usize> = None;
        let rows = &self.visible_rows;

        egui::ScrollArea::horizontal()
            .id_salt("tree_hscroll")
            .auto_shrink([false, true])
            .show(ui, |ui| {
                ui.set_min_width(table_w);
                Frame::none()
                    .fill(BG_HEADER)
                    .stroke(Stroke::new(1.0_f32, BORDER))
                    .inner_margin(Margin::symmetric(8.0, 5.0))
                    .show(ui, |ui| {
                        ui.set_width(table_w - 16.0);
                        ui.horizontal(|ui| {
                            ui.allocate_ui(Vec2::new(col_name, 16.0), |ui| {
                                ui.label(
                                    RichText::new("Name")
                                        .size(12.0)
                                        .strong()
                                        .color(INK_SECONDARY),
                                );
                            });
                            ui.allocate_ui_with_layout(
                                Vec2::new(col_size, 16.0),
                                Layout::right_to_left(Align::Center),
                                |ui| {
                                    ui.label(
                                        RichText::new("Size")
                                            .size(12.0)
                                            .strong()
                                            .color(INK_SECONDARY),
                                    );
                                },
                            );
                            ui.allocate_ui_with_layout(
                                Vec2::new(col_pct, 16.0),
                                Layout::right_to_left(Align::Center),
                                |ui| {
                                    ui.label(
                                        RichText::new("% of Parent")
                                            .size(12.0)
                                            .strong()
                                            .color(INK_SECONDARY),
                                    );
                                },
                            );
                            ui.allocate_ui_with_layout(
                                Vec2::new(col_files, 16.0),
                                Layout::right_to_left(Align::Center),
                                |ui| {
                                    ui.label(
                                        RichText::new("Files")
                                            .size(12.0)
                                            .strong()
                                            .color(INK_SECONDARY),
                                    );
                                },
                            );
                            ui.allocate_ui_with_layout(
                                Vec2::new(col_dirs, 16.0),
                                Layout::right_to_left(Align::Center),
                                |ui| {
                                    ui.label(
                                        RichText::new("Folders")
                                            .size(12.0)
                                            .strong()
                                            .color(INK_SECONDARY),
                                    );
                                },
                            );
                            ui.allocate_ui(Vec2::new(col_risk, 16.0), |ui| {
                                ui.label(
                                    RichText::new("Classification")
                                        .size(12.0)
                                        .strong()
                                        .color(INK_SECONDARY),
                                );
                            });
                        });
                    });

                Frame::none()
                    .fill(BG_SURFACE)
                    .stroke(Stroke::new(1.0_f32, BORDER))
                    .show(ui, |ui| {
                        ui.set_min_height(table_h);
                        ui.set_width(table_w);
                        egui::ScrollArea::vertical()
                            .id_salt("tree_vscroll")
                            .max_height(table_h)
                            .auto_shrink([false, false])
                            .show_rows(ui, row_h, rows.len(), |ui, range| {
                                for row_idx in range {
                                    let (id, depth) = rows[row_idx];
                                    let Some(node) = snap.tree_nodes.get(id) else {
                                        continue;
                                    };
                                    let is_sel = self.selected_node == Some(id);
                                    let bg = if is_sel {
                                        BG_SELECTED
                                    } else if row_idx % 2 == 1 {
                                        BG_ROW_ALT
                                    } else {
                                        BG_SURFACE
                                    };
                                    let parent_bytes = node
                                        .parent
                                        .and_then(|p| snap.tree_nodes.get(p))
                                        .map(|p| p.unique_bytes)
                                        .unwrap_or(node.unique_bytes);
                                    let pct = if parent_bytes > 0 {
                                        (node.unique_bytes as f64 / parent_bytes as f64)
                                            .clamp(0.0, 1.0)
                                    } else {
                                        0.0
                                    };

                                    let (row_rect, row_resp) = ui.allocate_exact_size(
                                        Vec2::new(table_w, row_h),
                                        egui::Sense::click(),
                                    );
                                    ui.painter().rect_filled(row_rect, Rounding::ZERO, bg);
                                    ui.painter().line_segment(
                                        [
                                            Pos2::new(row_rect.left(), row_rect.bottom()),
                                            Pos2::new(row_rect.right(), row_rect.bottom()),
                                        ],
                                        Stroke::new(1.0_f32, Color32::from_rgb(236, 240, 245)),
                                    );

                                    let has_children = !node.children.is_empty();
                                    let is_exp = self.expanded.contains(&id);
                                    let mut x = row_rect.left() + 8.0;
                                    let cy = row_rect.center().y;
                                    let name_right = x + col_name - 6.0;

                                    // Clamp indent so icon + name always stay inside col_name.
                                    let max_indent = (col_name - 90.0).clamp(0.0, 180.0);
                                    let indent = (depth as f32 * 14.0).min(max_indent);
                                    let chev_rect = Rect::from_center_size(
                                        Pos2::new(x + indent + 7.0, cy),
                                        Vec2::new(16.0, row_h),
                                    );
                                    if has_children {
                                        let chev = if is_exp { "v" } else { ">" };
                                        ui.painter().text(
                                            chev_rect.center(),
                                            egui::Align2::CENTER_CENTER,
                                            chev,
                                            FontId::monospace(11.0),
                                            INK_SECONDARY,
                                        );
                                        let chev_resp = ui.interact(
                                            chev_rect,
                                            ui.id().with(("chev", id)),
                                            egui::Sense::click(),
                                        );
                                        if chev_resp.clicked() {
                                            toggle_id = Some(id);
                                        }
                                    }

                                    // Crisp vector folder icon
                                    let glyph_color = match node.risk_label {
                                        "do not touch" => Color32::from_rgb(160, 74, 74),
                                        "usually safe to remove" => Color32::from_rgb(46, 128, 102),
                                        "safe with a catch" => Color32::from_rgb(184, 132, 46),
                                        _ => ACCENT,
                                    };
                                    let icon_rect = Rect::from_center_size(
                                        Pos2::new(x + indent + 24.0, cy),
                                        Vec2::new(13.0, 11.0),
                                    );
                                    draw_folder_glyph(ui.painter(), icon_rect, glyph_color);

                                    // Name strictly clipped to col_name
                                    let name_x = x + indent + 36.0;
                                    if name_x < name_right {
                                        let name_clip = Rect::from_min_max(
                                            Pos2::new(name_x, row_rect.top()),
                                            Pos2::new(name_right, row_rect.bottom()),
                                        );
                                        ui.painter().with_clip_rect(name_clip).text(
                                            Pos2::new(name_x, cy),
                                            egui::Align2::LEFT_CENTER,
                                            sanitize_text(&node.name),
                                            FontId::proportional(13.0),
                                            INK_PRIMARY,
                                        );
                                    }
                                    x += col_name;

                                    // Size
                                    ui.painter().text(
                                        Pos2::new(x + col_size - 4.0, cy),
                                        egui::Align2::RIGHT_CENTER,
                                        format_bytes(Some(node.unique_bytes)),
                                        FontId::monospace(12.0),
                                        INK_PRIMARY,
                                    );
                                    x += col_size;

                                    // Inline % of parent bar + label
                                    let bar_w = 68.0;
                                    let bar_rect = Rect::from_min_size(
                                        Pos2::new(x + 8.0, cy - 4.0),
                                        Vec2::new(bar_w, 8.0),
                                    );
                                    ui.painter()
                                        .rect_filled(bar_rect, Rounding::ZERO, BAR_TRACK);
                                    let fill_rect = Rect::from_min_size(
                                        bar_rect.min,
                                        Vec2::new(bar_rect.width() * pct as f32, bar_rect.height()),
                                    );
                                    ui.painter().rect_filled(fill_rect, Rounding::ZERO, ACCENT);
                                    ui.painter().text(
                                        Pos2::new(x + col_pct - 4.0, cy),
                                        egui::Align2::RIGHT_CENTER,
                                        format!("{:.1}%", pct * 100.0),
                                        FontId::monospace(11.0),
                                        INK_SECONDARY,
                                    );
                                    x += col_pct;

                                    // Files
                                    ui.painter().text(
                                        Pos2::new(x + col_files - 4.0, cy),
                                        egui::Align2::RIGHT_CENTER,
                                        format_count(node.file_count),
                                        FontId::monospace(11.0),
                                        INK_SECONDARY,
                                    );
                                    x += col_files;

                                    // Folders
                                    ui.painter().text(
                                        Pos2::new(x + col_dirs - 4.0, cy),
                                        egui::Align2::RIGHT_CENTER,
                                        format_count(node.dir_count),
                                        FontId::monospace(11.0),
                                        INK_SECONDARY,
                                    );
                                    x += col_dirs + 8.0;

                                    // Risk badge clipped cleanly inside badge_rect
                                    let (badge_bg, badge_fg) = risk_colors(node.risk_label);
                                    let badge_rect = Rect::from_min_size(
                                        Pos2::new(x, cy - 8.5),
                                        Vec2::new((col_risk - 12.0).max(80.0), 17.0),
                                    );
                                    ui.painter()
                                        .rect_filled(badge_rect, Rounding::ZERO, badge_bg);
                                    ui.painter().rect_stroke(
                                        badge_rect,
                                        Rounding::ZERO,
                                        Stroke::new(0.5_f32, BORDER),
                                    );
                                    ui.painter().with_clip_rect(badge_rect).text(
                                        Pos2::new(badge_rect.left() + 6.0, cy),
                                        egui::Align2::LEFT_CENTER,
                                        node.risk_label,
                                        FontId::proportional(11.0),
                                        badge_fg,
                                    );

                                    if row_resp.clicked() {
                                        clicked_id = Some(id);
                                    }
                                    if row_resp.double_clicked() && has_children {
                                        toggle_id = Some(id);
                                    }
                                }
                            });
                    });
            });

        if let Some(id) = clicked_id {
            self.selected_node = Some(id);
        }
        if let Some(id) = toggle_id {
            if !self.expanded.remove(&id) {
                self.expanded.insert(id);
            }
            self.rows_dirty = true;
        }

        // Bottom inspector bar for selected folder (grows safely on wrapped paths)
        ui.add_space(6.0);
        let Some(snap) = self.snapshot.as_ref() else {
            return;
        };
        Frame::none()
            .fill(BG_ROW_ALT)
            .stroke(Stroke::new(1.0_f32, BORDER))
            .rounding(Rounding::ZERO)
            .inner_margin(Margin::symmetric(10.0, 7.0))
            .show(ui, |ui| {
                ui.set_min_height(56.0);
                ui.set_width(ui.available_width());
                if let Some(sel_id) = self.selected_node {
                    if let Some(node) = snap.tree_nodes.get(sel_id) {
                        let cls = self.classifier.classify(&node.path);
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(sanitize_text(&node.path))
                                    .monospace()
                                    .size(12.0)
                                    .strong()
                                    .color(INK_PRIMARY),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.small_button("Copy path").clicked() {
                                    ui.ctx().output_mut(|o| o.copied_text = node.path.clone());
                                    self.status_toast =
                                        Some("Path copied to clipboard.".to_string());
                                }
                            });
                        });
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "Unique: {}  •  Logical: {}  •  Rule: {}",
                                    format_bytes(Some(node.unique_bytes)),
                                    format_bytes(Some(node.logical_bytes)),
                                    node.rule_id.unwrap_or("none (unknown)")
                                ))
                                .size(12.0)
                                .color(INK_SECONDARY),
                            );
                        });
                        let detail = match cls.method {
                            Some(m) => format!("{}  —  Method: {m}", cls.reason),
                            None => cls.reason.to_string(),
                        };
                        ui.label(RichText::new(detail).size(12.0).color(INK_MUTED));
                    }
                } else {
                    ui.label(
                        RichText::new(
                            "Select a folder row to inspect details and official method.",
                        )
                        .color(INK_MUTED),
                    );
                }
            });
    }

    fn ui_recommendations_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Dry-Run Recommendations")
                    .strong()
                    .size(14.0)
                    .color(INK_PRIMARY),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.add_sized(
                    [210.0, 22.0],
                    egui::TextEdit::singleline(&mut self.rec_filter)
                        .hint_text("Filter path, rule, or label..."),
                );
            });
        });
        ui.add_space(6.0);

        let Some(snap) = self.snapshot.as_ref() else {
            ui.label(
                RichText::new("Run a scan first to populate recommendations.").color(INK_SECONDARY),
            );
            return;
        };
        let report = &snap.report;

        // 4 flat KPI tiles
        ui.columns(4, |cols| {
            for (idx, (title, bytes, label_key)) in [
                (
                    "USUALLY SAFE",
                    report.usually_safe_bytes,
                    "usually safe to remove",
                ),
                (
                    "SAFE WITH A CATCH",
                    report.safe_with_catch_bytes,
                    "safe with a catch",
                ),
                (
                    "OFFICIAL METHOD",
                    report.official_method_bytes,
                    "remove by the official method",
                ),
                ("DO NOT TOUCH", report.protected_bytes, "do not touch"),
            ]
            .into_iter()
            .enumerate()
            {
                let (tint, fg) = risk_colors(label_key);
                Frame::none()
                    .fill(BG_SURFACE)
                    .stroke(Stroke::new(1.0_f32, BORDER))
                    .rounding(Rounding::ZERO)
                    .inner_margin(Margin::symmetric(10.0, 8.0))
                    .show(&mut cols[idx], |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(RichText::new(title).size(10.0).strong().color(fg));
                        ui.label(
                            RichText::new(format_bytes(Some(bytes)))
                                .size(18.0)
                                .strong()
                                .color(INK_PRIMARY),
                        );
                        let (bar_rect, _) = ui.allocate_exact_size(
                            Vec2::new(ui.available_width(), 3.0),
                            egui::Sense::hover(),
                        );
                        ui.painter().rect_filled(bar_rect, Rounding::ZERO, tint);
                        let accent_seg = Rect::from_min_size(
                            bar_rect.min,
                            Vec2::new((bar_rect.width() * 0.35).max(16.0), 3.0),
                        );
                        ui.painter().rect_filled(accent_seg, Rounding::ZERO, fg);
                    });
            }
        });

        ui.add_space(6.0);
        if let (Some(target), Some(free)) = (
            &report.suggested_target_drive,
            report.suggested_target_free_bytes,
        ) {
            ui.label(
                RichText::new(format!(
                    "Suggested target drive for relocations: {} ({} free)",
                    sanitize_text(target),
                    format_bytes(Some(free))
                ))
                .size(12.0)
                .color(INK_SECONDARY),
            );
        }
        ui.add_space(4.0);

        let filter = self.rec_filter.trim().to_ascii_lowercase();
        let filtered: Vec<_> = report
            .recommendations
            .iter()
            .enumerate()
            .filter(|(_, item)| {
                filter.is_empty()
                    || item.risk_label.to_ascii_lowercase().contains(&filter)
                    || item.path.to_ascii_lowercase().contains(&filter)
                    || item.rule_id.to_ascii_lowercase().contains(&filter)
            })
            .collect();

        Frame::none()
            .fill(BG_SURFACE)
            .stroke(Stroke::new(1.0_f32, BORDER))
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for (row_i, (orig_idx, item)) in filtered.iter().enumerate() {
                            let is_sel = self.selected_rec == Some(*orig_idx);
                            let bg = if is_sel {
                                BG_SELECTED
                            } else if row_i % 2 == 1 {
                                BG_ROW_ALT
                            } else {
                                BG_SURFACE
                            };
                            let (badge_bg, badge_fg) = risk_colors(item.risk_label);
                            let resp = Frame::none()
                                .fill(bg)
                                .inner_margin(Margin::symmetric(10.0, 6.0))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new(format_bytes(Some(item.unique_bytes)))
                                                .monospace()
                                                .strong()
                                                .color(INK_PRIMARY),
                                        );
                                        Frame::none()
                                            .fill(badge_bg)
                                            .rounding(Rounding::ZERO)
                                            .inner_margin(Margin::symmetric(6.0, 1.0))
                                            .show(ui, |ui| {
                                                ui.label(
                                                    RichText::new(item.risk_label)
                                                        .size(11.0)
                                                        .color(badge_fg),
                                                );
                                            });
                                        ui.label(
                                            RichText::new(item.rule_id).size(11.0).color(INK_MUTED),
                                        );
                                    });
                                    ui.label(
                                        RichText::new(sanitize_text(&item.path))
                                            .monospace()
                                            .size(12.0)
                                            .color(INK_PRIMARY),
                                    );
                                    let method = item.method.unwrap_or("—");
                                    ui.label(
                                        RichText::new(format!(
                                            "{}  •  Method: {method}",
                                            item.reason
                                        ))
                                        .size(12.0)
                                        .color(INK_SECONDARY),
                                    );
                                })
                                .response
                                .interact(egui::Sense::click());
                            if resp.clicked() {
                                self.selected_rec = Some(*orig_idx);
                            }
                            ui.separator();
                        }
                    });
            });
    }

    fn ui_recipes_tab(&mut self, ui: &mut egui::Ui) {
        ui.label(
            RichText::new("Migration Recipes (Dry-Run Preview)")
                .strong()
                .size(14.0)
                .color(INK_PRIMARY),
        );
        ui.label(
            RichText::new(
                "Generates a verifiable SHA-256 move plan. Live execution remains gated to CLI/VM workflows.",
            )
            .size(12.0)
            .color(INK_SECONDARY),
        );
        ui.add_space(8.0);

        let recipes = bundled_recipes();
        egui::ScrollArea::vertical()
            .id_salt("recipes_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.columns(2, |cols| {
                    cols[0].label(
                        RichText::new("BUNDLED RECIPES")
                            .size(11.0)
                            .strong()
                            .color(INK_SECONDARY),
                    );
                    cols[0].add_space(4.0);
                    for (idx, r) in recipes.iter().enumerate() {
                        let selected = self.selected_recipe_idx == idx;
                        let (bg, fg) = risk_colors(&r.metadata.risk_label);
                        let resp = Frame::none()
                            .fill(if selected { BG_SELECTED } else { BG_SURFACE })
                            .stroke(if selected {
                                Stroke::new(1.0_f32, ACCENT)
                            } else {
                                Stroke::new(1.0_f32, BORDER)
                            })
                            .rounding(Rounding::ZERO)
                            .inner_margin(Margin::symmetric(10.0, 8.0))
                            .show(&mut cols[0], |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(
                                    RichText::new(&r.metadata.app_name)
                                        .strong()
                                        .color(INK_PRIMARY),
                                );
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(&r.metadata.id)
                                            .monospace()
                                            .size(11.0)
                                            .color(INK_MUTED),
                                    );
                                    Frame::none()
                                        .fill(bg)
                                        .rounding(Rounding::ZERO)
                                        .inner_margin(Margin::symmetric(5.0, 1.0))
                                        .show(ui, |ui| {
                                            ui.label(
                                                RichText::new(&r.metadata.risk_label)
                                                    .size(10.0)
                                                    .color(fg),
                                            );
                                        });
                                });
                            })
                            .response
                            .interact(egui::Sense::click());
                        if resp.clicked() {
                            self.selected_recipe_idx = idx;
                            self.move_plan = None;
                            self.move_error = None;
                        }
                        cols[0].add_space(4.0);
                    }

                    if let Some(recipe) = recipes.get(self.selected_recipe_idx) {
                        cols[1].label(
                            RichText::new("DETAILS & PREVIEW")
                                .size(11.0)
                                .strong()
                                .color(INK_SECONDARY),
                        );
                        cols[1].add_space(4.0);
                        Frame::none()
                            .fill(BG_SURFACE)
                            .stroke(Stroke::new(1.0_f32, BORDER))
                            .rounding(Rounding::ZERO)
                            .inner_margin(Margin::same(12.0))
                            .show(&mut cols[1], |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(
                                    RichText::new(&recipe.metadata.app_name).strong().size(14.0),
                                );
                                ui.add_space(2.0);
                                ui.label(
                                    RichText::new(&recipe.metadata.supported_method_summary)
                                        .color(INK_SECONDARY),
                                );
                                ui.add_space(4.0);
                                ui.label(
                                    RichText::new(format!(
                                        "Official docs: {}",
                                        recipe.metadata.official_docs_url
                                    ))
                                    .size(12.0)
                                    .color(ACCENT),
                                );
                                ui.add_space(8.0);
                                ui.label(RichText::new("Target directory:").size(12.0));
                                ui.add_sized(
                                    [ui.available_width(), 24.0],
                                    egui::TextEdit::singleline(&mut self.move_target_input),
                                );
                                ui.add_space(6.0);
                                let btn = egui::Button::new(
                                    RichText::new("Generate Dry-Run Plan").color(Color32::WHITE),
                                )
                                .fill(ACCENT)
                                .stroke(Stroke::NONE);
                                if ui.add(btn).clicked() {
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

                        if let Some(err) = &self.move_error {
                            cols[1].add_space(6.0);
                            cols[1].colored_label(WARN_HIGH, err);
                        }
                        if let Some(plan) = &self.move_plan {
                            cols[1].add_space(6.0);
                            Frame::none()
                                .fill(BG_ROW_ALT)
                                .stroke(Stroke::new(1.0_f32, ACCENT))
                                .rounding(Rounding::ZERO)
                                .inner_margin(Margin::same(10.0))
                                .show(&mut cols[1], |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.label(
                                        RichText::new("DRY-RUN PLAN (no files copied)")
                                            .strong()
                                            .color(ACCENT),
                                    );
                                    ui.label(
                                        RichText::new(format!(
                                            "Source: {}",
                                            sanitize_text(&plan.source_dir)
                                        ))
                                        .monospace()
                                        .size(12.0),
                                    );
                                    ui.label(
                                        RichText::new(format!(
                                            "Target: {}",
                                            sanitize_text(&plan.target_dir)
                                        ))
                                        .monospace()
                                        .size(12.0),
                                    );
                                    ui.label(
                                        RichText::new(format!(
                                            "Files: {}  •  Unique: {}  •  Required free: {}",
                                            format_count(plan.file_count),
                                            format_bytes(Some(plan.unique_bytes)),
                                            format_bytes(Some(plan.required_free_bytes)),
                                        ))
                                        .size(12.0),
                                    );
                                    ui.label(
                                        RichText::new(format!("plan_sha256: {}", plan.plan_sha256))
                                            .monospace()
                                            .size(11.0),
                                    );
                                });
                        }
                    }
                });
            });
    }

    fn ui_safety_tab(ui: &mut egui::Ui) {
        ui.label(
            RichText::new("Safety Model & Risk Taxonomy")
                .strong()
                .size(14.0)
                .color(INK_PRIMARY),
        );
        ui.add_space(8.0);
        ui.columns(2, |cols| {
            Frame::none()
                .fill(BG_SURFACE)
                .stroke(Stroke::new(1.0_f32, BORDER))
                .rounding(Rounding::ZERO)
                .inner_margin(Margin::same(12.0))
                .show(&mut cols[0], |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new("FIVE EXACT RISK LABELS").size(11.0).strong().color(INK_SECONDARY));
                    ui.add_space(6.0);
                    for (lbl, desc) in [
                        ("usually safe to remove", "Regenerable caches and idle temp files."),
                        ("safe with a catch", "Relocatable or regenerable with a documented trade-off."),
                        ("remove by the official method", "Managed by Windows or an app installer/settings."),
                        ("do not touch", "Critical OS, boot, recovery, or system metadata."),
                        ("unknown", "Unmatched items; never moved or deleted."),
                    ] {
                        let (bg, fg) = risk_colors(lbl);
                        Frame::none()
                            .fill(bg)
                            .rounding(Rounding::ZERO)
                            .inner_margin(Margin::symmetric(6.0, 2.0))
                            .show(ui, |ui| {
                                ui.label(RichText::new(lbl).size(11.0).strong().color(fg));
                            });
                        ui.label(RichText::new(desc).size(12.0).color(INK_SECONDARY));
                        ui.add_space(4.0);
                    }
                });

            Frame::none()
                .fill(BG_SURFACE)
                .stroke(Stroke::new(1.0_f32, BORDER))
                .rounding(Rounding::ZERO)
                .inner_margin(Margin::same(12.0))
                .show(&mut cols[1], |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new("EIGHT SAFETY RULES").size(11.0).strong().color(INK_SECONDARY));
                    ui.add_space(6.0);
                    for rule in [
                        "1. Deterministic rules decide risk labels and allowed actions.",
                        "2. Read-only by default; changes require preview and confirmation.",
                        "3. Never delete or move directly under Windows or Program Files.",
                        "4. Unknown means untouched.",
                        "5. Moves follow detect -> preflight -> copy -> verify -> switch over -> test -> offer cleanup.",
                        "6. Handle junctions, symlinks, hard links, cloud placeholders, long paths, and ACL errors safely.",
                        "7. Treat file names and contents strictly as untrusted data.",
                        "8. Development and automated tests run on fixtures or disposable VMs.",
                    ] {
                        ui.label(RichText::new(rule).size(12.0).color(INK_PRIMARY));
                        ui.add_space(2.0);
                    }
                });
        });
    }
}

impl eframe::App for OffloadApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_scan();
        self.ui_toolbar(ctx);
        self.ui_sidebar(ctx);
        self.ui_statusbar(ctx);

        egui::CentralPanel::default()
            .frame(
                Frame::none()
                    .fill(BG_WINDOW)
                    .inner_margin(Margin::same(12.0)),
            )
            .show(ctx, |ui| match self.tab {
                Tab::Tree => self.ui_tree_tab(ui),
                Tab::Recommendations => self.ui_recommendations_tab(ui),
                Tab::Recipes => self.ui_recipes_tab(ui),
                Tab::Safety => Self::ui_safety_tab(ui),
            });
    }
}

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Offload")
            .with_inner_size([1180.0, 720.0])
            .with_min_inner_size([860.0, 540.0]),
        ..Default::default()
    };
    eframe::run_native(
        "Offload",
        options,
        Box::new(|cc| {
            OffloadApp::configure_theme(&cc.egui_ctx);
            Ok(Box::<OffloadApp>::default())
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_node(
        id: usize,
        parent: Option<usize>,
        name: &str,
        risk: &'static str,
        children: Vec<usize>,
    ) -> TreeNode {
        TreeNode {
            id,
            parent,
            name: name.to_string(),
            path: name.to_string(),
            unique_bytes: 100,
            logical_bytes: 100,
            file_count: 1,
            dir_count: children.len() as u64,
            risk_label: risk,
            rule_id: None,
            children,
        }
    }

    #[test]
    fn filter_finds_deep_descendants_beyond_depth_three() {
        let nodes = vec![
            mk_node(0, None, r"C:\", "unknown", vec![1]),
            mk_node(1, Some(0), "Users", "unknown", vec![2]),
            mk_node(2, Some(1), "dev", "unknown", vec![3]),
            mk_node(3, Some(2), "AppData", "unknown", vec![4]),
            mk_node(4, Some(3), "Local", "unknown", vec![5]),
            mk_node(5, Some(4), "Temp", "usually safe to remove", vec![]),
        ];
        let mut expanded = HashSet::new();
        expanded.insert(0);

        let collapsed = OffloadApp::collect_visible_rows(&nodes, &expanded, "");
        assert_eq!(collapsed, vec![(0, 0), (1, 1)]);

        let filtered = OffloadApp::collect_visible_rows(&nodes, &expanded, "temp");
        assert_eq!(
            filtered,
            vec![(0, 0), (1, 1), (2, 2), (3, 3), (4, 4), (5, 5)]
        );
    }
}
