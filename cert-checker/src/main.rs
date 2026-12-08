mod cert;

use std::sync::mpsc::{self, Receiver};
use std::thread;

use cert::{DomainGroup, Status};

use eframe::egui;
use egui_extras::{Column, TableBuilder};

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("证书批量检测工具")
            .with_inner_size([1180.0, 780.0])
            .with_min_inner_size([900.0, 600.0]),
        ..Default::default()
    };
    eframe::run_native(
        "证书批量检测工具",
        options,
        Box::new(|cc| {
            setup_fonts(&cc.egui_ctx);
            cc.egui_ctx.set_visuals(egui::Visuals::light());
            Ok(Box::new(CertCheckerApp::default()))
        }),
    )
}

/// 加载中文字体（系统字体，不打包进 exe，保持体积小巧）
fn setup_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    let candidates = [
        "C:/Windows/Fonts/msyh.ttc",
        "C:/Windows/Fonts/simhei.ttf",
        "C:/Windows/Fonts/simsun.ttc",
    ];
    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("cjk".to_owned(), egui::FontData::from_owned(bytes).into());
            fonts
                .families
                .entry(egui::FontFamily::Proportional)
                .or_default()
                .insert(0, "cjk".to_owned());
            fonts
                .families
                .entry(egui::FontFamily::Monospace)
                .or_default()
                .insert(0, "cjk".to_owned());
            break;
        }
    }
    ctx.set_fonts(fonts);
}

#[derive(Default)]
struct CertCheckerApp {
    domains_text: String,
    targets_text: String,
    port: u16,
    timeout_ms: u64,
    warn_days: i64,
    groups: Vec<DomainGroup>,
    running: bool,
    rx: Option<Receiver<Vec<DomainGroup>>>,
    message: String,
    /// 结果排序：按域名 / 按异常优先
    sort_by_issue: bool,
}

impl CertCheckerApp {
    fn start_check(&mut self) {
        let domains: Vec<String> = self
            .domains_text
            .lines()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
            .collect();
        let targets: Vec<String> = self
            .targets_text
            .lines()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
            .collect();

        if domains.is_empty() || targets.is_empty() {
            self.message = "请至少填写一个域名和一个目标 IP".to_string();
            return;
        }

        self.message = format!("检测中：{} 个域名 × {} 个目标 …", domains.len(), targets.len());
        self.running = true;
        self.groups.clear();

        let port = self.port;
        let timeout = self.timeout_ms;
        let warn = self.warn_days;
        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);

        thread::spawn(move || {
            let result = cert::check_all(&domains, &targets, port, timeout, warn);
            let _ = tx.send(result);
        });
    }

    fn render_config(&mut self, ui: &mut egui::Ui) {
        ui.heading("检测配置");
        ui.add_space(6.0);

        ui.label("域名列表（每行一个，# 开头为注释）");
        ui.add(
            egui::TextEdit::multiline(&mut self.domains_text)
                .desired_rows(7)
                .hint_text("bmsapi.bms16.com\napi.admin.bms16.com\nmemberapi.bms16.com")
                .code_editor(),
        );

        ui.add_space(8.0);
        ui.label("目标 IP（每行一个，可写 ip:端口）");
        ui.add(
            egui::TextEdit::multiline(&mut self.targets_text)
                .desired_rows(7)
                .hint_text("47.97.17.2\n121.199.173.65\n47.98.252.3:443")
                .code_editor(),
        );

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.label("端口");
            ui.add(egui::DragValue::new(&mut self.port).range(1..=65535));
        });
        ui.horizontal(|ui| {
            ui.label("超时(ms)");
            ui.add(egui::DragValue::new(&mut self.timeout_ms).range(500..=60000).speed(50));
        });
        ui.horizontal(|ui| {
            ui.label("过期预警(天)");
            ui.add(egui::DragValue::new(&mut self.warn_days).range(0..=365).speed(1));
        });

        ui.add_space(10.0);
        ui.horizontal(|ui| {
            let button = egui::Button::new(egui::RichText::new("开始检测").strong().color(egui::Color32::WHITE))
                .fill(egui::Color32::from_rgb(37, 99, 235));
            if ui.add_enabled(!self.running, button).clicked() {
                self.start_check();
            }
            if ui.button("填入示例").clicked() {
                self.domains_text = "api.admin.bms16.com\nbmsapi.bms16.com\nmemberapi.bms16.com\nrt.bms18.net".to_string();
                self.targets_text = "47.97.17.2\n121.199.173.65\n101.37.24.104\n121.41.16.154\n118.31.220.43\n47.98.252.3".to_string();
            }
            if ui.button("清空结果").clicked() {
                self.groups.clear();
                self.message.clear();
            }
        });

        ui.add_space(8.0);
        ui.separator();
        ui.add_space(8.0);
        ui.label(egui::RichText::new("说明").strong());
        ui.label(
            "工具会对每个「域名 × IP」组合建立带 SNI 的 TLS 连接，读取服务端返回的证书。\
             注意：若某台服务器并未配置该域名，会返回它的默认证书，需结合实际 DNS 指向判断。\
             同域名下若某台证书指纹与其他节点不同，会标记为「证书不一致」。",
        );
    }

    fn render_results(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("检测结果");
            ui.add_space(10.0);
            if self.groups.is_empty() {
                ui.label(egui::RichText::new("尚未检测").weak());
            } else {
                let issues: usize = self
                    .groups
                    .iter()
                    .flat_map(|g| g.results.iter())
                    .filter(|r| r.status != Status::Ok)
                    .count();
                let total: usize = self.groups.iter().map(|g| g.results.len()).sum();
                ui.label(format!("共 {} 项，其中 {} 项异常", total, issues));
                ui.add_space(6.0);
                ui.checkbox(&mut self.sort_by_issue, "异常优先");
            }
        });
        ui.add_space(6.0);

        if !self.message.is_empty() {
            ui.label(&self.message);
        }

        ui.add_space(6.0);
        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            let mut groups: Vec<&DomainGroup> = self.groups.iter().collect();
            if self.sort_by_issue {
                groups.sort_by_key(|g| {
                    std::cmp::Reverse(
                        g.results.iter().filter(|r| r.status != Status::Ok).count(),
                    )
                });
            }

            if groups.is_empty() {
                ui.label(egui::RichText::new("点击左侧「开始检测」运行。").weak());
                return;
            }

            for group in groups {
                ui.add_space(4.0);
                let frame = egui::Frame::group(ui.style())
                    .fill(egui::Color32::from_rgb(250, 250, 252))
                    .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(220, 222, 228)))
                    .inner_margin(egui::Margin::same(10));
                frame.show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.strong(&group.domain);
                        let issues = group.results.iter().filter(|r| r.status != Status::Ok).count();
                        if issues == 0 {
                            ui.label(status_tag(Status::Ok));
                        } else {
                            ui.label(
                                egui::RichText::new(format!("{} 项异常", issues))
                                    .color(status_color(Status::Expired))
                                    .strong(),
                            );
                        }
                    });

                    if let Some(note) = &group.inconsistency {
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new("⚠ 证书不一致：")
                                    .color(status_color(Status::Inconsistent))
                                    .strong(),
                            );
                            ui.label(egui::RichText::new(note).color(status_color(Status::Inconsistent)));
                        });
                    }

                    ui.add_space(6.0);
                    render_table(ui, group);
                });
            }
        });
    }

    fn render_footer(&self, ui: &mut egui::Ui) {
        ui.separator();
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new("状态说明：").weak());
            for s in [
                Status::Ok,
                Status::ExpiringSoon,
                Status::Expired,
                Status::SanMismatch,
                Status::Inconsistent,
                Status::Unreachable,
            ] {
                ui.label(status_tag(s));
            }
        });
    }
}

impl eframe::App for CertCheckerApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // 收取后台检测结果
        if let Some(rx) = &self.rx {
            if let Ok(groups) = rx.try_recv() {
                self.groups = groups;
                self.running = false;
                self.message = "检测完成".to_string();
                self.rx = None;
            }
        }
        if self.running {
            ctx.request_repaint();
        }

        egui::SidePanel::left("config_panel")
            .resizable(true)
            .default_width(320.0)
            .min_width(260.0)
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| self.render_config(ui));
            });

        egui::CentralPanel::default().show(ctx, |ui| {
            self.render_results(ui);
            self.render_footer(ui);
        });
    }
}

fn status_color(s: Status) -> egui::Color32 {
    match s {
        Status::Ok => egui::Color32::from_rgb(21, 128, 61),        // 绿
        Status::ExpiringSoon => egui::Color32::from_rgb(194, 65, 12), // 橙
        Status::Expired => egui::Color32::from_rgb(185, 28, 28),   // 红
        Status::SanMismatch => egui::Color32::from_rgb(147, 51, 234), // 紫
        Status::Inconsistent => egui::Color32::from_rgb(194, 65, 12), // 橙
        Status::Unreachable => egui::Color32::from_rgb(107, 114, 128), // 灰
    }
}

/// 状态标签：同时用颜色和文字，避免只靠颜色传达信息
fn status_tag(s: Status) -> egui::RichText {
    egui::RichText::new(format!("● {}", s.label()))
        .color(status_color(s))
        .strong()
}

fn render_table(ui: &mut egui::Ui, group: &DomainGroup) {
    let num_rows = group.results.len();
    TableBuilder::new(ui)
        .striped(true)
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::initial(140.0).at_least(110.0))
        .column(Column::initial(100.0).at_least(90.0))
        .column(Column::initial(160.0).at_least(120.0))
        .column(Column::initial(180.0).at_least(140.0))
        .column(Column::initial(170.0).at_least(120.0))
        .column(Column::initial(170.0).at_least(140.0))
        .column(Column::initial(80.0).at_least(70.0))
        .column(Column::remainder().at_least(160.0))
        .resizable(true)
        .header(22.0, |mut header| {
            header.col(|ui| { ui.strong("IP / 目标"); });
            header.col(|ui| { ui.strong("状态"); });
            header.col(|ui| { ui.strong("证书 CN"); });
            header.col(|ui| { ui.strong("签发者"); });
            header.col(|ui| { ui.strong("序列号"); });
            header.col(|ui| { ui.strong("到期时间"); });
            header.col(|ui| { ui.strong("剩余"); });
            header.col(|ui| { ui.strong("说明 / SAN"); });
        })
        .body(|mut body| {
            for r in &group.results {
                body.row(30.0, |mut row| {
                    row.col(|ui| { ui.label(&r.target); });
                    row.col(|ui| { ui.label(status_tag(r.status)); });
                    if let Some(c) = &r.cert {
                        row.col(|ui| { ui.label(&c.cn); });
                        row.col(|ui| { ui.label(&c.issuer).on_hover_text(&c.issuer); });
                        row.col(|ui| { ui.label(&c.serial).on_hover_text(&c.serial); });
                        row.col(|ui| { ui.label(&c.not_after); });
                        row.col(|ui| {
                            ui.label(
                                egui::RichText::new(format!("{} 天", c.days_left))
                                    .color(if c.days_left <= 30 {
                                        status_color(Status::ExpiringSoon)
                                    } else {
                                        egui::Color32::from_rgb(55, 65, 81)
                                    }),
                            );
                        });
                        row.col(|ui| {
                            ui.label(&r.detail);
                            if !c.san.is_empty() {
                                ui.label(
                                    egui::RichText::new(format!("SAN: {}", c.san.join(", ")))
                                        .weak()
                                        .small(),
                                )
                                .on_hover_text(c.san.join(", "));
                            }
                        });
                    } else {
                        row.col(|ui| { ui.label(egui::RichText::new("—").weak()); });
                        row.col(|ui| { ui.label(egui::RichText::new("—").weak()); });
                        row.col(|ui| { ui.label(egui::RichText::new("—").weak()); });
                        row.col(|ui| { ui.label(egui::RichText::new("—").weak()); });
                        row.col(|ui| { ui.label(egui::RichText::new("—").weak()); });
                        row.col(|ui| {
                            ui.label(egui::RichText::new(&r.detail).color(status_color(Status::Unreachable)));
                        });
                    }
                });
            }
            let _ = num_rows;
        });
}
