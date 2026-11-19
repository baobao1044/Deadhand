//! Native egui control panel for Deadhand.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui;
use egui_extras::{Column, TableBuilder};

use dh_core::ids::{ChainId, FindingId};
use dh_core::types::{
    Asset, ChainCandidate, Endpoint, Engagement, Finding, FindingStatus, Severity,
};
use dh_distill::redact::redact;
use dh_store::{Store, StoredEvent};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Probes,
    Findings,
    Surface,
    Chains,
    Events,
}

#[derive(Debug, Clone)]
struct ProbeRow {
    method: String,
    path: String,
    param: String,
    class: String,
    validated: bool,
    confidence: f32,
    reason: String,
}

pub fn run(db_path: PathBuf) -> eframe::Result<()> {
    let mut options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1380.0, 880.0])
            .with_min_inner_size([1020.0, 640.0])
            .with_title("Deadhand — Control Plane"),
        ..Default::default()
    };
    #[cfg(windows)]
    {
        // Vulkan/GL surfaces render blank on some Windows hybrid-GPU setups.
        // DX12 is the most reliable backend for the native panel.
        if let egui_wgpu::WgpuSetup::CreateNew(setup) = &mut options.wgpu_options.wgpu_setup {
            setup.instance_descriptor.backends = egui_wgpu::wgpu::Backends::DX12;
        }
    }
    eframe::run_native(
        "Deadhand — Control Plane",
        options,
        Box::new(move |cc| {
            install_theme(&cc.egui_ctx);
            Ok(Box::new(DeadhandApp::new(db_path)))
        }),
    )
}

fn install_theme(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    for (name, path) in [
        ("segoe", "C:/Windows/Fonts/segoeui.ttf"),
        ("consolas", "C:/Windows/Fonts/consola.ttf"),
    ] {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert(name.to_owned(), Arc::new(egui::FontData::from_owned(bytes)));
            let family = if name == "consolas" {
                egui::FontFamily::Monospace
            } else {
                egui::FontFamily::Proportional
            };
            fonts
                .families
                .entry(family)
                .or_default()
                .insert(0, name.to_owned());
        }
    }
    ctx.set_fonts(fonts);

    ctx.set_theme(egui::ThemePreference::Dark);
    ctx.all_styles_mut(|style| {
        style.visuals = egui::Visuals::dark();
        style.visuals.panel_fill = egui::Color32::from_rgb(13, 17, 23);
        style.visuals.window_fill = egui::Color32::from_rgb(22, 27, 34);
        style.visuals.extreme_bg_color = egui::Color32::from_rgb(9, 12, 17);
        style.visuals.faint_bg_color = egui::Color32::from_rgb(22, 27, 34);
        style.visuals.widgets.noninteractive.bg_fill = egui::Color32::from_rgb(22, 27, 34);
        style.visuals.widgets.inactive.bg_fill = egui::Color32::from_rgb(28, 33, 40);
        style.visuals.widgets.hovered.bg_fill = egui::Color32::from_rgb(38, 45, 55);
        style.visuals.selection.bg_fill = egui::Color32::from_rgb(31, 111, 235);
        style.spacing.item_spacing = egui::vec2(8.0, 6.0);
        style.spacing.button_padding = egui::vec2(10.0, 5.0);
    });
}

struct DeadhandApp {
    db_path: PathBuf,
    store: Option<Arc<Store>>,
    engagement: Option<Engagement>,
    assets: Vec<Asset>,
    endpoints: Vec<Endpoint>,
    findings: Vec<Finding>,
    chains: Vec<ChainCandidate>,
    events: Vec<StoredEvent>,
    probes: Vec<ProbeRow>,
    evidence_cache: HashMap<String, String>,
    tab: Tab,
    selected_finding: Option<FindingId>,
    selected_chain: Option<ChainId>,
    filter: String,
    auto_refresh: bool,
    last_load: Instant,
    error: Option<String>,
}

impl DeadhandApp {
    fn new(db_path: PathBuf) -> Self {
        let mut app = Self {
            db_path,
            store: None,
            engagement: None,
            assets: Vec::new(),
            endpoints: Vec::new(),
            findings: Vec::new(),
            chains: Vec::new(),
            events: Vec::new(),
            probes: Vec::new(),
            evidence_cache: HashMap::new(),
            tab: Tab::Overview,
            selected_finding: None,
            selected_chain: None,
            filter: String::new(),
            auto_refresh: true,
            last_load: Instant::now(),
            error: None,
        };
        app.reload();
        app
    }

    fn reload(&mut self) {
        if self.store.is_none() {
            match Store::open(&self.db_path) {
                Ok(store) => self.store = Some(Arc::new(store)),
                Err(error) => {
                    self.error = Some(format!("cannot open {}: {error}", self.db_path.display()));
                    return;
                }
            }
        }
        let Some(store) = &self.store else {
            return;
        };
        match store.list_engagements() {
            Ok(engagements) => {
                let Some(engagement) = engagements.into_iter().next() else {
                    self.error = Some("no engagement in database".to_string());
                    return;
                };
                self.engagement = Some(engagement.clone());
                match (
                    store.list_assets(engagement.id),
                    store.list_endpoints(engagement.id),
                    store.list_findings(engagement.id),
                    store.list_chains(engagement.id),
                    store.list_events(engagement.id, 0, 5_000),
                ) {
                    (Ok(assets), Ok(endpoints), Ok(findings), Ok(chains), Ok(events)) => {
                        self.assets = assets;
                        self.endpoints = endpoints;
                        self.findings = findings;
                        self.chains = chains;
                        self.probes = events
                            .iter()
                            .filter(|event| event.kind == "probe_attempt")
                            .filter_map(probe_from_event)
                            .collect();
                        self.events = events;
                        self.error = None;
                    }
                    _ => {
                        self.error = Some("failed to load engagement data".to_string());
                    }
                }
            }
            Err(error) => self.error = Some(format!("database error: {error}")),
        }
        self.last_load = Instant::now();
    }

    fn validated_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|finding| finding.status == FindingStatus::Validated)
            .count()
    }

    fn severity_count(&self, severity: Severity) -> usize {
        self.findings
            .iter()
            .filter(|finding| finding.severity == severity)
            .count()
    }

    fn evidence_preview(&mut self, path: &str) -> String {
        if let Some(cached) = self.evidence_cache.get(path) {
            return cached.clone();
        }
        let preview = std::fs::read_to_string(path)
            .ok()
            .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
            .map(|value| preview_from_json(&value))
            .unwrap_or_else(|| "evidence file unavailable".to_string());
        let preview = redact(&truncate(&preview, 6_000));
        self.evidence_cache
            .insert(path.to_string(), preview.clone());
        preview
    }
}

impl eframe::App for DeadhandApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        if self.auto_refresh && self.last_load.elapsed() > Duration::from_secs(2) {
            self.reload();
        }
        if self.auto_refresh {
            ctx.request_repaint_after(Duration::from_secs(1));
        }

        egui::containers::Panel::top("top")
            .exact_size(62.0)
            .show(ui, |ui| {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.heading(
                        egui::RichText::new("DEADHAND")
                            .strong()
                            .size(22.0)
                            .color(egui::Color32::from_rgb(230, 237, 243)),
                    );
                    ui.add_space(10.0);
                    if let Some(engagement) = &self.engagement {
                        ui.label(
                            egui::RichText::new(&engagement.name)
                                .size(16.0)
                                .color(egui::Color32::from_rgb(139, 148, 158)),
                        );
                        ui.label("·");
                        ui.monospace(&engagement.target);
                        ui.label("·");
                        badge(
                            ui,
                            &engagement.phase.to_string(),
                            egui::Color32::from_rgb(88, 166, 255),
                        );
                        badge(
                            ui,
                            &engagement.status.to_string(),
                            egui::Color32::from_rgb(63, 185, 80),
                        );
                    } else {
                        ui.label(self.db_path.display().to_string());
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Reload").clicked() {
                            self.reload();
                        }
                        ui.checkbox(&mut self.auto_refresh, "live");
                        if let Some(error) = &self.error {
                            ui.colored_label(egui::Color32::from_rgb(248, 81, 73), error);
                        }
                    });
                });
            });

        egui::containers::Panel::left("nav")
            .resizable(false)
            .exact_size(190.0)
            .show(ui, |ui| {
                ui.add_space(8.0);
                nav_button(ui, &mut self.tab, Tab::Overview, "Overview", None);
                nav_button(
                    ui,
                    &mut self.tab,
                    Tab::Probes,
                    "Probes",
                    Some(self.probes.len()),
                );
                nav_button(
                    ui,
                    &mut self.tab,
                    Tab::Findings,
                    "Findings",
                    Some(self.findings.len()),
                );
                nav_button(
                    ui,
                    &mut self.tab,
                    Tab::Surface,
                    "Surface",
                    Some(self.endpoints.len()),
                );
                nav_button(
                    ui,
                    &mut self.tab,
                    Tab::Chains,
                    "Chains",
                    Some(self.chains.len()),
                );
                nav_button(
                    ui,
                    &mut self.tab,
                    Tab::Events,
                    "Events",
                    Some(self.events.len()),
                );

                ui.add_space(16.0);
                ui.separator();
                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new("SEVERITY")
                        .size(10.0)
                        .color(egui::Color32::from_rgb(139, 148, 158)),
                );
                for severity in [
                    Severity::Critical,
                    Severity::High,
                    Severity::Medium,
                    Severity::Low,
                    Severity::Info,
                ] {
                    ui.horizontal(|ui| {
                        ui.colored_label(severity_color(severity), "●");
                        ui.label(severity.as_str());
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.monospace(self.severity_count(severity).to_string());
                        });
                    });
                }

                ui.add_space(16.0);
                ui.separator();
                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new("ENGINE")
                        .size(10.0)
                        .color(egui::Color32::from_rgb(139, 148, 158)),
                );
                ui.monospace(format!("deadhand {}", env!("CARGO_PKG_VERSION")));
                ui.monospace("deterministic core");
                ui.add_space(6.0);
                ui.small("No cloud calls are made by this panel.");
            });

        if let Some(finding_id) = self.selected_finding {
            egui::containers::Panel::right("inspector")
                .resizable(true)
                .default_size(400.0)
                .show(ui, |ui| {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        if let Some(finding) =
                            self.findings.iter().find(|f| f.id == finding_id).cloned()
                        {
                            self.finding_inspector(ui, &finding);
                        }
                    });
                });
        } else if let Some(chain_id) = self.selected_chain {
            egui::containers::Panel::right("chain_inspector")
                .resizable(true)
                .default_size(400.0)
                .show(ui, |ui| {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        if let Some(chain) = self.chains.iter().find(|c| c.id == chain_id).cloned()
                        {
                            chain_inspector(ui, &chain);
                        }
                    });
                });
        }

        egui::CentralPanel::default().show(ui, |ui| match self.tab {
            Tab::Overview => self.overview(ui),
            Tab::Probes => self.probes_table(ui),
            Tab::Findings => self.findings_table(ui),
            Tab::Surface => self.surface(ui),
            Tab::Chains => self.chains_view(ui),
            Tab::Events => self.events_table(ui),
        });
    }
}

impl DeadhandApp {
    fn overview(&mut self, ui: &mut egui::Ui) {
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            stat_card(
                ui,
                "Validated",
                self.validated_count(),
                egui::Color32::from_rgb(63, 185, 80),
            );
            stat_card(
                ui,
                "Findings",
                self.findings.len(),
                egui::Color32::from_rgb(230, 237, 243),
            );
            stat_card(
                ui,
                "Probes",
                self.probes.len(),
                egui::Color32::from_rgb(88, 166, 255),
            );
            stat_card(
                ui,
                "Endpoints",
                self.endpoints.len(),
                egui::Color32::from_rgb(210, 153, 34),
            );
            stat_card(
                ui,
                "Chains",
                self.chains.len(),
                egui::Color32::from_rgb(255, 123, 114),
            );
            stat_card(
                ui,
                "Events",
                self.events.len(),
                egui::Color32::from_rgb(139, 148, 158),
            );
        });
        ui.add_space(12.0);

        ui.label(
            egui::RichText::new("SIGNAL QUALITY")
                .size(11.0)
                .color(egui::Color32::from_rgb(139, 148, 158)),
        );
        let total = self.probes.len().max(1) as f32;
        let validated = self.probes.iter().filter(|probe| probe.validated).count() as f32;
        ui.add(
            egui::ProgressBar::new(validated / total)
                .desired_width(360.0)
                .text(format!(
                    "{}/{} probe signals validated",
                    validated as usize,
                    self.probes.len()
                )),
        );
        ui.add_space(12.0);

        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(
                    egui::RichText::new("RECENT FINDINGS")
                        .size(11.0)
                        .color(egui::Color32::from_rgb(139, 148, 158)),
                );
                let mut findings = self.findings.clone();
                findings.sort_by(|a, b| {
                    severity_rank(b.severity)
                        .cmp(&severity_rank(a.severity))
                        .then_with(|| {
                            b.cvss_score
                                .unwrap_or(0.0)
                                .partial_cmp(&a.cvss_score.unwrap_or(0.0))
                                .unwrap_or(std::cmp::Ordering::Equal)
                        })
                });
                for finding in findings.iter().take(8) {
                    ui.horizontal(|ui| {
                        ui.colored_label(severity_color(finding.severity), "●");
                        if ui
                            .selectable_label(
                                self.selected_finding == Some(finding.id),
                                &finding.title,
                            )
                            .clicked()
                        {
                            self.selected_finding = Some(finding.id);
                            self.selected_chain = None;
                        }
                    });
                }
            });
            ui.separator();
            ui.vertical(|ui| {
                ui.label(
                    egui::RichText::new("LATEST EVENTS")
                        .size(11.0)
                        .color(egui::Color32::from_rgb(139, 148, 158)),
                );
                for event in self.events.iter().rev().take(10) {
                    ui.horizontal(|ui| {
                        ui.monospace(
                            egui::RichText::new(&event.kind)
                                .color(egui::Color32::from_rgb(88, 166, 255)),
                        );
                        ui.label(
                            egui::RichText::new(&event.agent)
                                .color(egui::Color32::from_rgb(139, 148, 158)),
                        );
                        ui.label(truncate(&event.payload.to_string(), 90));
                    });
                }
            });
        });
    }

    fn findings_table(&mut self, ui: &mut egui::Ui) {
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label("Filter");
            ui.add(egui::TextEdit::singleline(&mut self.filter).hint_text("class, title, path"));
            ui.label(format!("{} findings", self.findings.len()));
        });
        ui.add_space(4.0);
        let filter = self.filter.to_ascii_lowercase();
        let mut findings: Vec<Finding> = self
            .findings
            .iter()
            .filter(|finding| {
                filter.is_empty()
                    || finding.title.to_ascii_lowercase().contains(&filter)
                    || finding.class.as_str().contains(&filter)
                    || finding
                        .param
                        .as_deref()
                        .map(|param| param.to_ascii_lowercase().contains(&filter))
                        .unwrap_or(false)
            })
            .cloned()
            .collect();
        findings.sort_by(|a, b| {
            severity_rank(b.severity)
                .cmp(&severity_rank(a.severity))
                .then_with(|| {
                    b.cvss_score
                        .unwrap_or(0.0)
                        .partial_cmp(&a.cvss_score.unwrap_or(0.0))
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
        });

        let mut clicked: Option<FindingId> = None;
        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .column(Column::exact(86.0))
            .column(Column::exact(150.0))
            .column(Column::remainder())
            .column(Column::exact(100.0))
            .column(Column::exact(58.0))
            .header(22.0, |mut header| {
                header.col(|ui| {
                    ui.strong("Severity");
                });
                header.col(|ui| {
                    ui.strong("Class");
                });
                header.col(|ui| {
                    ui.strong("Title");
                });
                header.col(|ui| {
                    ui.strong("Param");
                });
                header.col(|ui| {
                    ui.strong("CVSS");
                });
            })
            .body(|body| {
                body.rows(22.0, findings.len(), |mut row| {
                    let index = row.index();
                    let finding = &findings[index];
                    row.col(|ui| {
                        ui.colored_label(
                            severity_color(finding.severity),
                            finding.severity.as_str(),
                        );
                    });
                    row.col(|ui| {
                        ui.monospace(finding.class.as_str());
                    });
                    row.col(|ui| {
                        if ui
                            .selectable_label(
                                self.selected_finding == Some(finding.id),
                                &finding.title,
                            )
                            .clicked()
                        {
                            clicked = Some(finding.id);
                        }
                    });
                    row.col(|ui| {
                        ui.monospace(finding.param.as_deref().unwrap_or("-"));
                    });
                    row.col(|ui| {
                        ui.monospace(
                            finding
                                .cvss_score
                                .map(|score| format!("{score:.1}"))
                                .unwrap_or_else(|| "-".to_string()),
                        );
                    });
                });
            });
        if let Some(id) = clicked {
            self.selected_finding = Some(id);
            self.selected_chain = None;
        }
    }

    fn probes_table(&mut self, ui: &mut egui::Ui) {
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label("Filter");
            ui.add(
                egui::TextEdit::singleline(&mut self.filter).hint_text("path, parameter, class"),
            );
            let validated = self.probes.iter().filter(|probe| probe.validated).count();
            ui.label(format!(
                "{} probes · {} validated",
                self.probes.len(),
                validated
            ));
        });
        ui.add_space(4.0);
        let filter = self.filter.to_ascii_lowercase();
        let probes: Vec<ProbeRow> = self
            .probes
            .iter()
            .filter(|probe| {
                filter.is_empty()
                    || probe.path.to_ascii_lowercase().contains(&filter)
                    || probe.param.to_ascii_lowercase().contains(&filter)
                    || probe.class.to_ascii_lowercase().contains(&filter)
            })
            .cloned()
            .collect();
        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .column(Column::exact(52.0))
            .column(Column::exact(110.0))
            .column(Column::exact(170.0))
            .column(Column::exact(100.0))
            .column(Column::exact(70.0))
            .column(Column::remainder())
            .header(22.0, |mut header| {
                header.col(|ui| {
                    ui.strong("Result");
                });
                header.col(|ui| {
                    ui.strong("Class");
                });
                header.col(|ui| {
                    ui.strong("Endpoint");
                });
                header.col(|ui| {
                    ui.strong("Param");
                });
                header.col(|ui| {
                    ui.strong("Conf");
                });
                header.col(|ui| {
                    ui.strong("Reason");
                });
            })
            .body(|body| {
                body.rows(22.0, probes.len(), |mut row| {
                    let probe = &probes[row.index()];
                    row.col(|ui| {
                        if probe.validated {
                            ui.colored_label(egui::Color32::from_rgb(63, 185, 80), "VALID");
                        } else {
                            ui.colored_label(egui::Color32::from_rgb(139, 148, 158), "—");
                        }
                    });
                    row.col(|ui| {
                        ui.monospace(&probe.class);
                    });
                    row.col(|ui| {
                        ui.monospace(format!("{} {}", probe.method, probe.path));
                    });
                    row.col(|ui| {
                        ui.monospace(&probe.param);
                    });
                    row.col(|ui| {
                        ui.monospace(format!("{:.2}", probe.confidence));
                    });
                    row.col(|ui| {
                        ui.label(truncate(&probe.reason, 120));
                    });
                });
            });
    }

    fn surface(&mut self, ui: &mut egui::Ui) {
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label("Filter");
            ui.add(egui::TextEdit::singleline(&mut self.filter).hint_text("method or path"));
            ui.label(format!(
                "{} assets · {} endpoints",
                self.assets.len(),
                self.endpoints.len()
            ));
        });
        ui.add_space(4.0);
        let filter = self.filter.to_ascii_lowercase();
        let endpoints: Vec<Endpoint> = self
            .endpoints
            .iter()
            .filter(|endpoint| {
                filter.is_empty()
                    || endpoint.method.to_ascii_lowercase().contains(&filter)
                    || endpoint.path.to_ascii_lowercase().contains(&filter)
            })
            .cloned()
            .collect();
        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .column(Column::exact(70.0))
            .column(Column::exact(240.0))
            .column(Column::remainder())
            .column(Column::exact(90.0))
            .column(Column::exact(70.0))
            .header(22.0, |mut header| {
                header.col(|ui| {
                    ui.strong("Method");
                });
                header.col(|ui| {
                    ui.strong("Path");
                });
                header.col(|ui| {
                    ui.strong("Parameters");
                });
                header.col(|ui| {
                    ui.strong("Auth");
                });
                header.col(|ui| {
                    ui.strong("Status");
                });
            })
            .body(|body| {
                body.rows(22.0, endpoints.len(), |mut row| {
                    let endpoint = &endpoints[row.index()];
                    row.col(|ui| {
                        ui.monospace(&endpoint.method);
                    });
                    row.col(|ui| {
                        ui.monospace(&endpoint.path);
                    });
                    row.col(|ui| {
                        ui.label(
                            endpoint
                                .params
                                .iter()
                                .map(|param| format!("{} ({:?})", param.name, param.location))
                                .collect::<Vec<_>>()
                                .join(", "),
                        );
                    });
                    row.col(|ui| {
                        ui.monospace(
                            endpoint
                                .auth_required
                                .map(|value| value.to_string())
                                .unwrap_or_else(|| "?".to_string()),
                        );
                    });
                    row.col(|ui| {
                        ui.monospace(
                            endpoint
                                .status_code
                                .map(|value| value.to_string())
                                .unwrap_or_default(),
                        );
                    });
                });
            });

        ui.add_space(10.0);
        ui.label(
            egui::RichText::new("ASSETS")
                .size(11.0)
                .color(egui::Color32::from_rgb(139, 148, 158)),
        );
        for asset in &self.assets {
            ui.horizontal(|ui| {
                ui.monospace(format!("{:?}", asset.kind));
                ui.label(&asset.value);
            });
        }
    }

    fn chains_view(&mut self, ui: &mut egui::Ui) {
        ui.add_space(6.0);
        ui.label(format!("{} candidate attack chains", self.chains.len()));
        ui.add_space(4.0);
        let chains = self.chains.clone();
        for chain in &chains {
            let selected = self.selected_chain == Some(chain.id);
            let response = egui::Frame::group(ui.style())
                .fill(if selected {
                    egui::Color32::from_rgb(28, 33, 40)
                } else {
                    egui::Color32::from_rgb(22, 27, 34)
                })
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        badge(
                            ui,
                            &chain.impact,
                            if chain.impact == "rce" {
                                egui::Color32::from_rgb(248, 81, 73)
                            } else {
                                egui::Color32::from_rgb(210, 153, 34)
                            },
                        );
                        ui.strong(&chain.title);
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.monospace(format!("conf {:.2}", chain.confidence));
                        });
                    });
                    for (index, step) in chain.steps.iter().take(6).enumerate() {
                        ui.horizontal(|ui| {
                            ui.monospace(format!("{}.", index + 1));
                            ui.label(&step.action);
                            if !step.gain.is_empty() {
                                ui.label(
                                    egui::RichText::new(step.gain.join(","))
                                        .color(egui::Color32::from_rgb(63, 185, 80)),
                                );
                            }
                        });
                    }
                });
            if response.response.interact(egui::Sense::click()).clicked() {
                self.selected_chain = Some(chain.id);
                self.selected_finding = None;
            }
            ui.add_space(6.0);
        }
    }

    fn events_table(&mut self, ui: &mut egui::Ui) {
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label("Filter");
            ui.add(egui::TextEdit::singleline(&mut self.filter).hint_text("kind, agent, payload"));
            ui.label(format!("{} events", self.events.len()));
        });
        ui.add_space(4.0);
        let filter = self.filter.to_ascii_lowercase();
        let events: Vec<&StoredEvent> = self
            .events
            .iter()
            .rev()
            .filter(|event| {
                filter.is_empty()
                    || event.kind.to_ascii_lowercase().contains(&filter)
                    || event.agent.to_ascii_lowercase().contains(&filter)
                    || event
                        .payload
                        .to_string()
                        .to_ascii_lowercase()
                        .contains(&filter)
            })
            .take(800)
            .collect();
        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .column(Column::exact(120.0))
            .column(Column::exact(110.0))
            .column(Column::exact(150.0))
            .column(Column::remainder())
            .header(22.0, |mut header| {
                header.col(|ui| {
                    ui.strong("Time");
                });
                header.col(|ui| {
                    ui.strong("Agent");
                });
                header.col(|ui| {
                    ui.strong("Kind");
                });
                header.col(|ui| {
                    ui.strong("Payload");
                });
            })
            .body(|body| {
                body.rows(22.0, events.len(), |mut row| {
                    let event = events[row.index()];
                    row.col(|ui| {
                        ui.monospace(event.ts.format("%H:%M:%S").to_string());
                    });
                    row.col(|ui| {
                        ui.monospace(&event.agent);
                    });
                    row.col(|ui| {
                        ui.monospace(&event.kind);
                    });
                    row.col(|ui| {
                        ui.label(truncate(&event.payload.to_string(), 180));
                    });
                });
            });
    }

    fn finding_inspector(&mut self, ui: &mut egui::Ui, finding: &Finding) {
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            badge(
                ui,
                finding.severity.as_str(),
                severity_color(finding.severity),
            );
            ui.label(
                egui::RichText::new(finding.class.to_string())
                    .monospace()
                    .color(egui::Color32::from_rgb(139, 148, 158)),
            );
        });
        ui.heading(&finding.title);
        ui.add_space(6.0);
        egui::Grid::new("finding_meta")
            .num_columns(2)
            .spacing([12.0, 4.0])
            .show(ui, |ui| {
                meta(ui, "Status", finding.status_as_str());
                meta(
                    ui,
                    "CVSS",
                    &format!(
                        "{} ({})",
                        finding
                            .cvss_score
                            .map(|score| format!("{score:.1}"))
                            .unwrap_or_else(|| "-".to_string()),
                        finding.cvss_vector.as_deref().unwrap_or("-")
                    ),
                );
                meta(ui, "CWE", finding.cwe.as_deref().unwrap_or("-"));
                meta(ui, "Parameter", finding.param.as_deref().unwrap_or("-"));
                meta(ui, "Confidence", &format!("{:.2}", finding.confidence));
                meta(ui, "Created by", &finding.created_by);
                meta(
                    ui,
                    "Validated by",
                    finding.validated_by.as_deref().unwrap_or("-"),
                );
            });
        ui.add_space(8.0);
        if let Some(impact) = &finding.impact {
            ui.label(
                egui::RichText::new("IMPACT")
                    .size(10.0)
                    .color(egui::Color32::from_rgb(139, 148, 158)),
            );
            ui.label(impact);
            ui.add_space(6.0);
        }
        if let Some(remediation) = &finding.remediation {
            ui.label(
                egui::RichText::new("REMEDIATION")
                    .size(10.0)
                    .color(egui::Color32::from_rgb(139, 148, 158)),
            );
            ui.label(remediation);
            ui.add_space(6.0);
        }
        ui.label(
            egui::RichText::new("EVIDENCE")
                .size(10.0)
                .color(egui::Color32::from_rgb(139, 148, 158)),
        );
        let evidence: Vec<(String, String)> = finding
            .evidence
            .iter()
            .map(|evidence| {
                (
                    format!("{:?} · {}", evidence.kind, evidence.path),
                    evidence.path.clone(),
                )
            })
            .collect();
        for (label, path) in evidence {
            let preview = self.evidence_preview(&path);
            ui.collapsing(label, |ui| {
                ui.monospace(preview);
            });
        }
        if !self.chains.is_empty() {
            ui.add_space(6.0);
            ui.label(
                egui::RichText::new("CHAINS")
                    .size(10.0)
                    .color(egui::Color32::from_rgb(139, 148, 158)),
            );
            for chain in &self.chains {
                if chain
                    .steps
                    .iter()
                    .any(|step| step.endpoint_id == finding.endpoint_id)
                {
                    ui.label(format!("• {}", chain.title));
                }
            }
        }
    }
}

fn chain_inspector(ui: &mut egui::Ui, chain: &ChainCandidate) {
    ui.add_space(8.0);
    badge(
        ui,
        &chain.impact,
        if chain.impact == "rce" {
            egui::Color32::from_rgb(248, 81, 73)
        } else {
            egui::Color32::from_rgb(210, 153, 34)
        },
    );
    ui.heading(&chain.title);
    ui.label(format!("Confidence {:.2}", chain.confidence));
    ui.add_space(8.0);
    for (index, step) in chain.steps.iter().enumerate() {
        ui.horizontal(|ui| {
            ui.monospace(format!("{}.", index + 1));
            ui.vertical(|ui| {
                ui.label(&step.action);
                if !step.gain.is_empty() {
                    ui.label(
                        egui::RichText::new(format!("gain: {}", step.gain.join(", ")))
                            .color(egui::Color32::from_rgb(63, 185, 80)),
                    );
                }
            });
        });
    }
}

fn nav_button(ui: &mut egui::Ui, tab: &mut Tab, value: Tab, label: &str, count: Option<usize>) {
    let selected = *tab == value;
    let text = match count {
        Some(count) => format!("{label}  ·  {count}"),
        None => label.to_string(),
    };
    if ui
        .add_sized(
            [ui.available_width(), 30.0],
            egui::Button::selectable(selected, text),
        )
        .clicked()
    {
        *tab = value;
    }
}

fn stat_card(ui: &mut egui::Ui, label: &str, value: usize, color: egui::Color32) {
    egui::Frame::group(ui.style())
        .fill(egui::Color32::from_rgb(22, 27, 34))
        .corner_radius(egui::CornerRadius::same(6))
        .show(ui, |ui| {
            ui.set_min_width(105.0);
            ui.vertical(|ui| {
                ui.label(
                    egui::RichText::new(value.to_string())
                        .size(24.0)
                        .strong()
                        .color(color),
                );
                ui.label(
                    egui::RichText::new(label)
                        .size(10.0)
                        .color(egui::Color32::from_rgb(139, 148, 158)),
                );
            });
        });
}

fn badge(ui: &mut egui::Ui, text: &str, color: egui::Color32) {
    egui::Frame::NONE
        .fill(color.gamma_multiply(0.18))
        .corner_radius(egui::CornerRadius::same(10))
        .inner_margin(egui::Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).size(11.0).strong().color(color));
        });
}

fn meta(ui: &mut egui::Ui, label: &str, value: &str) {
    ui.label(
        egui::RichText::new(label)
            .size(11.0)
            .color(egui::Color32::from_rgb(139, 148, 158)),
    );
    ui.monospace(value);
    ui.end_row();
}

fn severity_color(severity: Severity) -> egui::Color32 {
    match severity {
        Severity::Critical => egui::Color32::from_rgb(248, 81, 73),
        Severity::High => egui::Color32::from_rgb(255, 123, 114),
        Severity::Medium => egui::Color32::from_rgb(210, 153, 34),
        Severity::Low => egui::Color32::from_rgb(88, 166, 255),
        Severity::Info => egui::Color32::from_rgb(139, 148, 158),
    }
}

fn severity_rank(severity: Severity) -> u8 {
    match severity {
        Severity::Info => 0,
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    }
}

fn probe_from_event(event: &StoredEvent) -> Option<ProbeRow> {
    let payload = &event.payload;
    Some(ProbeRow {
        method: payload.get("method")?.as_str()?.to_string(),
        path: payload.get("path")?.as_str()?.to_string(),
        param: payload.get("param")?.as_str()?.to_string(),
        class: payload.get("probe_class")?.as_str()?.to_string(),
        validated: payload
            .get("validated")
            .and_then(|value| value.as_bool())
            .unwrap_or(false),
        confidence: payload
            .get("confidence")
            .and_then(|value| value.as_f64())
            .unwrap_or(0.0) as f32,
        reason: payload
            .get("reason")
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .to_string(),
    })
}

fn preview_from_json(value: &serde_json::Value) -> String {
    if let Some(first) = value
        .get("evidence")
        .and_then(|value| value.as_array())
        .and_then(|items| items.first())
    {
        if let Some(preview) = first
            .get("response")
            .and_then(|response| response.get("body_preview"))
            .and_then(|value| value.as_str())
        {
            return preview.to_string();
        }
    }
    if let Some(preview) = value
        .get("response")
        .and_then(|response| response.get("body_preview"))
        .and_then(|value| value.as_str())
    {
        return preview.to_string();
    }
    if let Some(body) = value.get("body").and_then(|value| value.as_str()) {
        return body.to_string();
    }
    truncate(&value.to_string(), 2_000)
}

fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        text.chars().take(max_chars).collect()
    }
}
