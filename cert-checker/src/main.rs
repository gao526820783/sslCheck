// 发布版只显示 GUI 窗口，不弹出控制台；调试构建与测试保留控制台输出
#![cfg_attr(all(not(debug_assertions), not(test)), windows_subsystem = "windows")]

mod cert;

use std::sync::mpsc::{self, Receiver};
use std::thread;

use cert::{DomainGroup, Status};

use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Vec2};
use egui_extras::{Column, TableBuilder};

/// 左侧配置面板宽度
const CONFIG_WIDTH: f32 = 340.0;

/// 状态栏与排序共用的状态顺序
const ALL_STATUSES: [Status; 7] = [
    Status::Ok,
    Status::ExpiringSoon,
    Status::Expired,
    Status::NotYetValid,
    Status::SanMismatch,
    Status::Inconsistent,
    Status::Unreachable,
];

fn status_index(s: Status) -> usize {
    match s {
        Status::Ok => 0,
        Status::ExpiringSoon => 1,
        Status::Expired => 2,
        Status::NotYetValid => 3,
        Status::SanMismatch => 4,
        Status::Inconsistent => 5,
        Status::Unreachable => 6,
    }
}

/// 视觉基调：浅色中性灰阶工作台。层级只用留白与 1px 分隔线表达，不使用卡片描边；
/// 蓝色是唯一强调色，语义色只出现在状态标识上。
mod theme {
    use eframe::egui::{self, Color32, CornerRadius, FontFamily, FontId, Stroke, TextStyle, Vec2};

    pub fn canvas() -> Color32 {
        Color32::from_rgb(249, 250, 251)
    }
    pub fn surface() -> Color32 {
        Color32::WHITE
    }
    pub fn line() -> Color32 {
        Color32::from_rgb(229, 231, 235)
    }
    pub fn ink() -> Color32 {
        Color32::from_rgb(17, 24, 39)
    }
    pub fn ink_muted() -> Color32 {
        Color32::from_rgb(107, 114, 128)
    }
    pub fn accent() -> Color32 {
        Color32::from_rgb(37, 99, 235)
    }
    fn control() -> Color32 {
        Color32::from_rgb(243, 244, 246)
    }
    fn control_hover() -> Color32 {
        Color32::from_rgb(236, 238, 242)
    }
    fn control_active() -> Color32 {
        Color32::from_rgb(229, 231, 235)
    }
    fn control_line() -> Color32 {
        Color32::from_rgb(209, 213, 219)
    }

    pub fn apply(ctx: &egui::Context) {
        let mut style = (*ctx.style()).clone();

        style.text_styles = [
            (TextStyle::Heading, FontId::new(17.0, FontFamily::Proportional)),
            (TextStyle::Body, FontId::new(13.0, FontFamily::Proportional)),
            (TextStyle::Button, FontId::new(13.0, FontFamily::Proportional)),
            (TextStyle::Small, FontId::new(11.0, FontFamily::Proportional)),
            (TextStyle::Monospace, FontId::new(12.0, FontFamily::Monospace)),
        ]
        .into();

        style.spacing.item_spacing = Vec2::new(8.0, 8.0);
        style.spacing.button_padding = Vec2::new(12.0, 6.0);
        style.spacing.interact_size.y = 30.0;

        let mut v = egui::Visuals::light();
        v.panel_fill = canvas();
        v.window_fill = surface();
        v.extreme_bg_color = surface();
        v.faint_bg_color = Color32::from_rgb(248, 249, 251);
        v.hyperlink_color = accent();
        v.selection.bg_fill = accent().linear_multiply(0.16);
        v.selection.stroke = Stroke::new(1.0, accent());
        v.override_text_color = Some(ink());

        v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, line());
        v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, ink());

        let radius = CornerRadius::same(6);
        v.widgets.inactive.bg_fill = control();
        v.widgets.inactive.weak_bg_fill = control();
        v.widgets.inactive.bg_stroke = Stroke::new(1.0, line());
        v.widgets.inactive.corner_radius = radius;
        v.widgets.inactive.fg_stroke = Stroke::new(1.0, ink());

        v.widgets.hovered.bg_fill = control_hover();
        v.widgets.hovered.weak_bg_fill = control_hover();
        v.widgets.hovered.bg_stroke = Stroke::new(1.0, control_line());
        v.widgets.hovered.corner_radius = radius;
        v.widgets.hovered.fg_stroke = Stroke::new(1.0, ink());

        v.widgets.active.bg_fill = control_active();
        v.widgets.active.weak_bg_fill = control_active();
        v.widgets.active.bg_stroke = Stroke::new(1.0, control_line());
        v.widgets.active.corner_radius = radius;
        v.widgets.active.fg_stroke = Stroke::new(1.0, ink());

        v.widgets.open.bg_fill = control();
        v.widgets.open.weak_bg_fill = control();
        v.widgets.open.bg_stroke = Stroke::new(1.0, line());
        v.widgets.open.corner_radius = radius;
        v.widgets.open.fg_stroke = Stroke::new(1.0, ink());

        style.visuals = v;
        ctx.set_style(style);
    }
}

fn main() -> eframe::Result<()> {
    // 应用图标随 exe 内嵌，不依赖外部文件
    let icon = eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon.png"))
        .expect("内置图标解析失败");
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("证书批量检测工具")
            .with_inner_size([1240.0, 800.0])
            .with_min_inner_size([960.0, 620.0])
            .with_icon(std::sync::Arc::new(icon)),
        ..Default::default()
    };
    eframe::run_native(
        "证书批量检测工具",
        options,
        Box::new(|cc| {
            setup_fonts(&cc.egui_ctx);
            theme::apply(&cc.egui_ctx);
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
    /// 左侧配置面板是否展开
    config_open: bool,
    /// 每次收到新结果 +1，用于触发结果淡入
    results_epoch: u64,
}

/// 默认值与使用说明保持一致：端口 443、超时 8000ms、预警 30 天
impl Default for CertCheckerApp {
    fn default() -> Self {
        Self {
            domains_text: String::new(),
            targets_text: String::new(),
            port: 443,
            timeout_ms: 8000,
            warn_days: 30,
            groups: Vec::new(),
            running: false,
            rx: None,
            message: String::new(),
            sort_by_issue: false,
            config_open: true,
            results_epoch: 0,
        }
    }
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
        ui.add_space(2.0);
        ui.label(RichText::new("检测配置").size(15.0).strong());
        ui.label(
            RichText::new("对每个「域名 × IP」建立带 SNI 的 TLS 连接，读取服务端返回的证书")
                .small()
                .color(theme::ink_muted()),
        );
        ui.add_space(14.0);

        field_label(ui, "域名");
        ui.add(
            egui::TextEdit::multiline(&mut self.domains_text)
                .desired_rows(7)
                .hint_text("bmsapi.bms16.com\napi.admin.bms16.com\nmemberapi.bms16.com")
                .code_editor(),
        );
        ui.add_space(8.0);

        field_label(ui, "目标 IP");
        ui.add(
            egui::TextEdit::multiline(&mut self.targets_text)
                .desired_rows(7)
                .hint_text("47.97.17.2\n121.199.173.65\n47.98.252.3:443")
                .code_editor(),
        );
        ui.add_space(8.0);

        field_label(ui, "参数");
        egui::Grid::new("params")
            .num_columns(2)
            .spacing([12.0, 8.0])
            .show(ui, |ui| {
                ui.label(RichText::new("端口").color(theme::ink_muted()));
                ui.add(egui::DragValue::new(&mut self.port).range(1..=65535));
                ui.end_row();
                ui.label(RichText::new("超时 (ms)").color(theme::ink_muted()));
                ui.add(egui::DragValue::new(&mut self.timeout_ms).range(500..=60000).speed(50));
                ui.end_row();
                ui.label(RichText::new("过期预警 (天)").color(theme::ink_muted()));
                ui.add(egui::DragValue::new(&mut self.warn_days).range(0..=365).speed(1));
                ui.end_row();
            });

        ui.add_space(14.0);
        let label = if self.running { "检测中…" } else { "开始检测" };
        let primary = egui::Button::new(RichText::new(label).strong().color(Color32::WHITE))
            .fill(theme::accent())
            .corner_radius(CornerRadius::same(6))
            .min_size(Vec2::new(ui.available_width(), 34.0));
        if ui.add_enabled(!self.running, primary).clicked() {
            self.start_check();
        }

        ui.add_space(4.0);
        ui.horizontal(|ui| {
            if ui.button("填入示例").clicked() {
                self.domains_text = "api.admin.bms16.com\nbmsapi.bms16.com\nmemberapi.bms16.com\nrt.bms18.net".to_string();
                self.targets_text = "47.97.17.2\n121.199.173.65\n101.37.24.104\n121.41.16.154\n118.31.220.43\n47.98.252.3".to_string();
            }
            if ui.button("清空结果").clicked() {
                self.groups.clear();
                self.message.clear();
            }
        });

        ui.add_space(10.0);
        ui.separator();
        ui.add_space(4.0);
        egui::CollapsingHeader::new(RichText::new("说明").color(theme::ink_muted()))
            .default_open(false)
            .show(ui, |ui| {
                ui.label(
                    RichText::new(
                        "若某台服务器并未配置该域名，会返回它的默认证书，需结合实际 DNS 指向判断。\
                         同域名下若某台证书指纹与其他节点不同，会标记为「证书不一致」。",
                    )
                    .small()
                    .color(theme::ink_muted()),
                );
            });
    }

    fn render_results(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("检测结果").size(15.0).strong());
            ui.add_space(4.0);
            if self.running {
                ui.add(egui::Spinner::new().size(14.0));
            }
            if !self.message.is_empty() {
                ui.label(RichText::new(&self.message).color(theme::ink_muted()));
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let toggle = if self.config_open { "◀ 收起配置" } else { "▶ 展开配置" };
                if ui.small_button(toggle).clicked() {
                    self.config_open = !self.config_open;
                }
                if !self.groups.is_empty() {
                    ui.checkbox(&mut self.sort_by_issue, "异常优先");
                }
            });
        });

        if !self.groups.is_empty() {
            let total: usize = self.groups.iter().map(|g| g.results.len()).sum();
            let issues: usize = self
                .groups
                .iter()
                .flat_map(|g| g.results.iter())
                .filter(|r| r.status != Status::Ok)
                .count();
            ui.label(
                RichText::new(format!("共 {} 项 · {} 项异常", total, issues))
                    .small()
                    .color(theme::ink_muted()),
            );
        }

        ui.add_space(10.0);
        ui.separator();
        ui.add_space(4.0);

        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            if self.groups.is_empty() {
                ui.add_space(48.0);
                ui.vertical_centered(|ui| {
                    ui.label(
                        RichText::new(if self.running {
                            "正在检测…"
                        } else {
                            "在左侧填写域名与目标 IP，然后点击「开始检测」"
                        })
                        .color(theme::ink_muted()),
                    );
                });
                return;
            }

            // 新结果到达时整体淡入
            let fade = ui.ctx().animate_bool_with_time(
                egui::Id::new(("results_fade", self.results_epoch)),
                true,
                0.22,
            );

            let mut groups: Vec<&DomainGroup> = self.groups.iter().collect();
            if self.sort_by_issue {
                groups.sort_by_key(|g| {
                    std::cmp::Reverse(g.results.iter().filter(|r| r.status != Status::Ok).count())
                });
            }

            ui.scope(|ui| {
                ui.set_opacity(fade);
                for (i, group) in groups.iter().copied().enumerate() {
                    if i > 0 {
                        ui.add_space(14.0);
                        ui.separator();
                        ui.add_space(10.0);
                    }

                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&group.domain).strong());
                        let issues = group.results.iter().filter(|r| r.status != Status::Ok).count();
                        if issues == 0 {
                            ui.label(status_tag(Status::Ok));
                        } else {
                            ui.label(
                                RichText::new(format!("{} 项异常", issues))
                                    .color(status_color(Status::Expired))
                                    .strong(),
                            );
                        }
                    });

                    if let Some(note) = &group.inconsistency {
                        ui.label(
                            RichText::new(format!("⚠ 证书不一致：{}", note))
                                .color(status_color(Status::Inconsistent)),
                        );
                    }

                    ui.add_space(6.0);
                    render_table(ui, group);
                }
            });
        });
    }

    /// 底部状态栏：图例与各状态计数合并成一行
    fn render_status_bar(&self, ui: &mut egui::Ui) {
        let mut counts = [0usize; ALL_STATUSES.len()];
        for g in &self.groups {
            for r in &g.results {
                counts[status_index(r.status)] += 1;
            }
        }

        ui.horizontal_wrapped(|ui| {
            for (i, status) in ALL_STATUSES.iter().enumerate() {
                ui.label(status_tag(*status));
                ui.label(RichText::new(counts[i].to_string()).color(theme::ink_muted()));
                ui.add_space(8.0);
            }
        });
    }
}

impl eframe::App for CertCheckerApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // 收取后台检测结果
        if let Some(rx) = &self.rx {
            match rx.try_recv() {
                Ok(groups) => {
                    self.groups = groups;
                    self.running = false;
                    self.message = "检测完成".to_string();
                    self.rx = None;
                    self.results_epoch += 1;
                }
                Err(mpsc::TryRecvError::Empty) => {}
                // 后台线程已结束但没发结果（panic）：必须复位，否则按钮永久禁用且每帧空转
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.running = false;
                    self.rx = None;
                    self.message = "检测异常终止，请重试".to_string();
                }
            }
        }
        if self.running {
            ctx.request_repaint();
        }

        // 配置面板：折叠 / 展开做 160ms 宽度过渡
        let t = ctx.animate_bool_with_time(egui::Id::new("config_open"), self.config_open, 0.16);
        if t > 0.01 {
            let mut panel = egui::SidePanel::left("config_panel")
                .frame(
                    egui::Frame::side_top_panel(&ctx.style())
                        .fill(theme::surface())
                        .inner_margin(Margin::same(16)),
                )
                .show_separator_line(true);
            panel = if t < 0.999 {
                panel.exact_width(CONFIG_WIDTH * t).resizable(false)
            } else {
                panel.default_width(CONFIG_WIDTH).min_width(280.0)
            };
            panel.show(ctx, |ui| self.render_config(ui));
        }

        // 底部状态栏用独立面板固定在窗口底部，避免被结果区滚动区挤出可视范围
        egui::TopBottomPanel::bottom("status_bar")
            .frame(
                egui::Frame::side_top_panel(&ctx.style())
                    .fill(theme::canvas())
                    .inner_margin(Margin::symmetric(20, 10)),
            )
            .show_separator_line(true)
            .show(ctx, |ui| self.render_status_bar(ui));

        egui::CentralPanel::default()
            .frame(
                egui::Frame::central_panel(&ctx.style())
                    .fill(theme::canvas())
                    .inner_margin(Margin::same(20)),
            )
            .show(ctx, |ui| self.render_results(ui));
    }
}

fn field_label(ui: &mut egui::Ui, text: &str) {
    ui.label(RichText::new(text).strong());
    ui.add_space(2.0);
}

fn status_color(s: Status) -> egui::Color32 {
    match s {
        Status::Ok => egui::Color32::from_rgb(21, 128, 61),          // 绿
        Status::ExpiringSoon => egui::Color32::from_rgb(194, 65, 12), // 橙
        Status::Expired => egui::Color32::from_rgb(185, 28, 28),     // 红
        Status::NotYetValid => egui::Color32::from_rgb(3, 105, 161), // 蓝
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
    TableBuilder::new(ui)
        .striped(true)
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::initial(130.0).at_least(100.0))
        .column(Column::initial(96.0).at_least(88.0))
        .column(Column::initial(160.0).at_least(120.0))
        .column(Column::initial(180.0).at_least(140.0))
        .column(Column::initial(170.0).at_least(120.0))
        .column(Column::initial(170.0).at_least(140.0))
        .column(Column::initial(76.0).at_least(68.0))
        .column(Column::remainder().at_least(160.0))
        .resizable(true)
        .header(24.0, |mut header| {
            for title in [
                "IP / 目标",
                "状态",
                "证书 CN",
                "签发者",
                "序列号",
                "到期时间",
                "剩余",
                "说明 / SAN",
            ] {
                header.col(|ui| {
                    ui.label(RichText::new(title).strong().color(theme::ink_muted()));
                });
            }
        })
        .body(|mut body| {
            for r in &group.results {
                body.row(28.0, |mut row| {
                    row.col(|ui| {
                        ui.label(&r.target);
                    });
                    row.col(|ui| {
                        ui.label(status_tag(r.status));
                    });
                    if let Some(c) = &r.cert {
                        row.col(|ui| {
                            ui.label(&c.cn);
                        });
                        row.col(|ui| {
                            ui.label(&c.issuer).on_hover_text(&c.issuer);
                        });
                        row.col(|ui| {
                            ui.label(&c.serial).on_hover_text(&c.serial);
                        });
                        row.col(|ui| {
                            ui.label(&c.not_after);
                        });
                        row.col(|ui| {
                            ui.label(
                                RichText::new(format!("{} 天", c.days_left)).color(
                                    if c.days_left <= group.warn_days {
                                        status_color(Status::ExpiringSoon)
                                    } else {
                                        theme::ink()
                                    },
                                ),
                            );
                        });
                        row.col(|ui| {
                            ui.label(&r.detail);
                            if !c.san.is_empty() {
                                ui.label(
                                    RichText::new(format!("SAN: {}", c.san.join(", ")))
                                        .weak()
                                        .small(),
                                )
                                .on_hover_text(c.san.join(", "));
                            }
                        });
                    } else {
                        for _ in 0..5 {
                            row.col(|ui| {
                                ui.label(RichText::new("—").weak());
                            });
                        }
                        row.col(|ui| {
                            ui.label(
                                RichText::new(&r.detail).color(status_color(Status::Unreachable)),
                            );
                        });
                    }
                });
            }
        });
}
