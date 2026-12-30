#![windows_subsystem = "windows"]
mod engine;
mod fa;
mod net;
mod sources;
mod widgets;

use eframe::egui::{self, Align, Color32, CornerRadius, Layout, RichText, Sense, Stroke, Vec2};
use egui_extras::{Column, TableBuilder};
use engine::{Msg, Options, Row, Status, Vless};
use fa::fa;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::Instant;
use widgets::*;

const AS209242: usize = 0;
const CLOUDFLARE: usize = 1;
const GCORE: usize = 2;
const MANUAL: usize = 3;
const FILE: usize = 4;

#[derive(Clone, Copy, PartialEq)]
enum Sort {
    Ip,
    Status,
    Ping,
    Delay,
    Down,
    Up,
}

struct Page {
    use_config: bool,
    source: usize,
    manual: String,
    file: Option<(PathBuf, usize)>,
    link: String,
    down_url: String,
    port: usize,
    count: usize,
    speed_top: usize,
    parallel: usize,
    seconds: usize,
    speed: bool,
    upload: bool,
    rows: Vec<Row>,
    index: HashMap<String, usize>,
    total: usize,
    phase: String,
    progress: f32,
    note: String,
    running: Option<(Receiver<Msg>, Arc<AtomicBool>)>,
    good_only: bool,
    sort: (Sort, bool),
}

impl Page {
    fn new(use_config: bool) -> Page {
        Page {
            use_config,
            source: AS209242,
            manual: String::new(),
            file: None,
            link: String::new(),
            down_url: engine::DOWN_URL.into(),
            port: 443,
            count: 200,
            speed_top: 30,
            parallel: 3,
            seconds: 6,
            speed: true,
            upload: false,
            rows: Vec::new(),
            index: HashMap::new(),
            total: 0,
            phase: "Ready".into(),
            progress: 0.0,
            note: String::new(),
            running: None,
            good_only: false,
            sort: (Sort::Delay, true),
        }
    }

    fn poll(&mut self) -> Option<String> {
        let mut error = None;
        let mut finished = false;
        let Some((rx, stop)) = &self.running else { return None };
        while let Ok(msg) = rx.try_recv() {
            match msg {
                Msg::Total(n) => self.total = n,
                Msg::Note(n) => self.note = n,
                Msg::Progress(name, done, all) => {
                    self.phase = format!("{name}   {done} / {all}");
                    self.progress = done as f32 / all.max(1) as f32;
                }
                Msg::Row(row) => match self.index.get(&row.ip) {
                    Some(&i) => self.rows[i] = row,
                    None => {
                        self.index.insert(row.ip.clone(), self.rows.len());
                        self.rows.push(row);
                    }
                },
                Msg::Done(result) => {
                    finished = true;
                    self.phase = if stop.load(Ordering::SeqCst) {
                        "Stopped".into()
                    } else if result.is_err() {
                        "Error".into()
                    } else if self.rows.is_empty() {
                        "Done  •  nothing connected".into()
                    } else {
                        "Done".into()
                    };
                    if !stop.load(Ordering::SeqCst) {
                        error = result.err();
                    }
                }
            }
        }
        if finished {
            self.running = None;
            if self.speed {
                self.sort = (Sort::Down, false);
            }
        }
        error
    }

    fn visible(&self) -> Vec<usize> {
        let mut v: Vec<usize> = (0..self.rows.len())
            .filter(|&i| !self.good_only || self.rows[i].status == Status::Ok)
            .collect();
        let (key, ascending) = self.sort;
        v.sort_by(|&a, &b| {
            let (a, b) = (&self.rows[a], &self.rows[b]);
            let o = match key {
                Sort::Ip => ip_key(&a.ip).cmp(&ip_key(&b.ip)),
                Sort::Status => (a.status as u8).cmp(&(b.status as u8)),
                Sort::Ping => a.ping.unwrap_or(u32::MAX).cmp(&b.ping.unwrap_or(u32::MAX)),
                Sort::Delay => a.delay.cmp(&b.delay),
                Sort::Down => a.down.unwrap_or(-1.0).total_cmp(&b.down.unwrap_or(-1.0)),
                Sort::Up => a.up.unwrap_or(-1.0).total_cmp(&b.up.unwrap_or(-1.0)),
            };
            if ascending { o } else { o.reverse() }
        });
        v
    }

    /// Working addresses, fastest first (or every connected one when speed test was off).
    fn good(&self) -> Vec<String> {
        let mut ok: Vec<&Row> = self.rows.iter().filter(|r| r.status == Status::Ok).collect();
        ok.sort_by(|a, b| b.down.unwrap_or(0.0).total_cmp(&a.down.unwrap_or(0.0)));
        if ok.is_empty() {
            ok = self.rows.iter().filter(|r| r.status == Status::Connected).collect();
        }
        ok.iter().map(|r| r.ip.clone()).collect()
    }
}

fn ip_key(ip: &str) -> (u32, &str) {
    (ip.parse::<std::net::Ipv4Addr>().map(u32::from).unwrap_or(u32::MAX), ip)
}

struct App {
    pages: [Page; 2],
    current: usize,
    dir: PathBuf,
    xray: Arc<std::sync::Mutex<Option<Result<(), String>>>>,
    toast: Option<(String, Instant)>,
    alert: Option<String>,
    lists: [String; 3],
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> App {
        setup_style(&cc.egui_ctx);
        let dir = std::env::current_exe().ok().and_then(|p| p.parent().map(PathBuf::from)).unwrap_or_default();
        let mut pages = [Page::new(false), Page::new(true)];
        if let Ok(text) = std::fs::read_to_string(dir.join("settings.txt")) {
            pages[1].link = text.lines().find(|l| l.starts_with("vless://")).unwrap_or("").to_string();
        }
        let xray = Arc::new(std::sync::Mutex::new(None));
        let (state, d, ctx) = (xray.clone(), dir.clone(), cc.egui_ctx.clone());
        std::thread::spawn(move || {
            let result = engine::ensure_xray(&d).map(|_| ());
            *state.lock().unwrap() = Some(result);
            ctx.request_repaint();
        });
        let count = |items: Vec<String>| format!("{} ranges", items.len());
        let lists = [
            count(sources::extract(sources::AS209242)),
            count(sources::extract(sources::CLOUDFLARE)),
            count(sources::extract(sources::GCORE)),
        ];
        App { pages, current: 0, dir, xray, toast: None, alert: None, lists }
    }

    fn say(&mut self, text: impl Into<String>) {
        self.toast = Some((text.into(), Instant::now()));
    }

    fn save_settings(&self) {
        let link = self.pages[1].link.replace(['\r', '\n'], "");
        let _ = std::fs::write(self.dir.join("settings.txt"), link.trim());
    }

    fn use_file(&mut self, path: PathBuf) {
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if size > 20_000_000 {
            self.alert = Some("فایل خیلی بزرگ است (بیشتر از 20MB).".into());
            return;
        }
        let entries = std::fs::read(&path).map(|b| sources::extract(&String::from_utf8_lossy(&b)).len()).unwrap_or(0);
        if entries == 0 {
            self.alert = Some("در این فایل هیچ IP پیدا نشد.".into());
            return;
        }
        let page = &mut self.pages[self.current];
        page.file = Some((path, entries));
        page.source = FILE;
    }

    fn start(&mut self, ctx: &egui::Context) {
        self.save_settings();
        let dir = self.dir.clone();
        let page = &mut self.pages[self.current];
        if page.use_config {
            if let Err(e) = Vless::parse(&page.link) {
                self.alert = Some(e);
                return;
            }
        }
        let source = page.source;
        let (manual, file, max) = (page.manual.clone(), page.file.as_ref().map(|f| f.0.clone()), if source <= GCORE { page.count } else { 200_000 });
        if source == FILE && file.is_none() {
            self.alert = Some("اول با Choose File فایل IP را انتخاب کنید.".into());
            return;
        }
        let gcore_direct = !page.use_config && source == GCORE && page.down_url.contains("speed.cloudflare.com");
        let options = Options {
            use_config: page.use_config,
            link: page.link.clone(),
            down_url: page.down_url.clone(),
            port: page.port as u16,
            speed: page.speed && !gcore_direct,
            upload: page.upload,
            speed_top: page.speed_top,
            parallel: page.parallel,
            seconds: page.seconds as u64,
        };
        page.rows.clear();
        page.index.clear();
        page.total = 0;
        page.progress = 0.0;
        page.note.clear();
        page.phase = "Preparing ...".into();
        page.sort = (Sort::Delay, true);
        let (tx, rx) = channel();
        let stop = Arc::new(AtomicBool::new(false));
        page.running = Some((rx, stop.clone()));
        let app_dir = dir.clone();
        let list = move |tx: &std::sync::mpsc::Sender<Msg>| {
            let items = match source {
                AS209242 => sources::extract(sources::AS209242),
                CLOUDFLARE => sources::extract(sources::CLOUDFLARE),
                GCORE => {
                    let (items, origin) = sources::gcore(&app_dir);
                    let _ = tx.send(Msg::Note(origin.into()));
                    items
                }
                MANUAL => sources::extract(&manual),
                _ => {
                    let bytes = std::fs::read(file.unwrap_or_default()).map_err(|e| e.to_string())?;
                    sources::extract(&String::from_utf8_lossy(&bytes))
                }
            };
            Ok(sources::pick(&items, max))
        };
        let ctx = ctx.clone();
        engine::spawn(options, dir, list, stop, tx, move || ctx.request_repaint());
    }

    fn sidebar(&mut self, ui: &mut egui::Ui) {
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(Vec2::splat(34.0), Sense::hover());
            let p = ui.painter();
            p.rect_filled(r, CornerRadius::same(10), ACCENT);
            for (i, h) in [8.0, 14.0, 20.0].iter().enumerate() {
                let x = r.left() + 8.0 + i as f32 * 7.0;
                let bar = egui::Rect::from_min_max(egui::pos2(x, r.bottom() - 7.0 - h), egui::pos2(x + 4.0, r.bottom() - 7.0));
                p.rect_filled(bar, CornerRadius::same(1), Color32::WHITE);
            }
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                ui.label(RichText::new("IP Tester").font(bold(17.0)).color(TEXT));
                ui.label(RichText::new("v3.0  •  Rust").font(regular(10.5)).color(MUTED));
            });
        });
        ui.add_space(22.0);
        if nav(ui, "IP Scan", "تست مستقیم IP", self.current == 0) {
            self.current = 0;
        }
        if nav(ui, "Config Test", "تست با کانفیگ شما", self.current == 1) {
            self.current = 1;
        }
        ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
            let (text, color) = match &*self.xray.lock().unwrap() {
                None => ("Xray: preparing ...", AMBER),
                Some(Ok(())) => ("Xray: ready", GREEN),
                Some(Err(_)) => ("Xray: error", RED),
            };
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
                ui.painter().circle_filled(r.center(), 4.0, color);
                ui.label(RichText::new(text).font(regular(12.0)).color(MUTED));
            });
        });
    }

    fn source_card(&mut self, ui: &mut egui::Ui) {
        let captions = self.lists.clone();
        let mut choose = false;
        let page = &mut self.pages[self.current];
        let idle = page.running.is_none();
        card(ui, |ui| {
            let hint = match page.source {
                MANUAL => "هر خط یک IP، رنج یا دامنه",
                FILE => "فقط IPهای داخل فایل شما تست می‌شوند",
                _ => "لیست داخل برنامه است",
            };
            title(ui, "IP Source", hint);
            ui.add_enabled_ui(idle, |ui| {
                let file_caption = page.file.as_ref().map_or("txt / csv".to_string(), |f| format!("{} entries", f.1));
                chips(
                    ui,
                    &[("AS209242", &captions[0]), ("Cloudflare", &captions[1]), ("Gcore", &captions[2]), ("Manual", "type / paste"), ("My File", &file_caption)],
                    &mut page.source,
                );
                if page.source == MANUAL {
                    ui.add_space(8.0);
                    egui::ScrollArea::vertical().id_salt("manual").max_height(48.0).show(ui, |ui| {
                        ui.add(egui::TextEdit::multiline(&mut page.manual).desired_rows(2).desired_width(f32::INFINITY).hint_text("1.2.3.4   104.16.0.0/24   example.com"));
                    });
                }
                if page.source == FILE {
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        choose = button(ui, "Choose File", ACCENT, Vec2::new(120.0, 30.0), idle);
                        match &page.file {
                            Some((p, n)) => ui.label(RichText::new(format!("{}   •   {} entries", p.file_name().unwrap_or_default().to_string_lossy(), n)).color(GREEN)),
                            None => ui.label(RichText::new(fa("فایل را انتخاب کنید یا داخل پنجره بکشید")).color(MUTED)),
                        };
                    });
                }
                if !page.use_config && page.source == GCORE {
                    ui.add_space(6.0);
                    ui.label(RichText::new(fa("برای سرعت IPهای Gcore از Config Test استفاده کنید")).color(AMBER).font(regular(12.0)));
                }
            });
        });
        if choose {
            if let Some(path) = rfd::FileDialog::new().add_filter("IP list", &["txt", "csv"]).add_filter("All files", &["*"]).pick_file() {
                self.use_file(path);
            }
        }
    }

    fn config_card(&mut self, ui: &mut egui::Ui) {
        let page = &mut self.pages[1];
        let idle = page.running.is_none();
        card(ui, |ui| {
            ui.add_enabled_ui(idle, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("VLESS Config").font(bold(13.0)).color(TEXT));
                    ui.add_space(6.0);
                    let width = ui.available_width() - 84.0;
                    ui.add_sized([width, 30.0], egui::TextEdit::singleline(&mut page.link).hint_text("vless://..."));
                    if button(ui, "Paste", HOVER, Vec2::new(76.0, 30.0), idle) {
                        if let Ok(text) = arboard::Clipboard::new().and_then(|mut c| c.get_text()) {
                            page.link = text.trim().to_string();
                        }
                    }
                });
            });
        });
    }

    fn settings_card(&mut self, ui: &mut egui::Ui) {
        let page = &mut self.pages[self.current];
        let idle = page.running.is_none();
        card(ui, |ui| {
            ui.add_enabled_ui(idle, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 14.0;
                    number(ui, "IP count", &mut page.count, 1, 100_000, page.source <= GCORE);
                    number(ui, "Speed top", &mut page.speed_top, 1, 10_000, page.speed);
                    number(ui, "Parallel", &mut page.parallel, 1, 10, page.speed);
                    number(ui, "Seconds / IP", &mut page.seconds, 2, 30, page.speed);
                    if !page.use_config {
                        number(ui, "Port", &mut page.port, 1, 65535, true);
                    }
                    ui.add_space(8.0);
                    ui.vertical(|ui| {
                        toggle(ui, "Speed test", &mut page.speed);
                        if page.use_config {
                            toggle(ui, "Upload test", &mut page.upload);
                        }
                    });
                    if !page.use_config {
                        ui.vertical(|ui| {
                            ui.label(RichText::new("Speed URL").font(regular(11.5)).color(MUTED));
                            ui.add_sized([ui.available_width().max(120.0), 28.0], egui::TextEdit::singleline(&mut page.down_url));
                        });
                    }
                });
            });
        });
    }

    fn run_card(&mut self, ui: &mut egui::Ui) {
        let mut start = false;
        let page = &mut self.pages[self.current];
        card(ui, |ui| {
            ui.horizontal(|ui| {
                if let Some((_, stop)) = &page.running {
                    let stopping = stop.load(Ordering::SeqCst);
                    if button(ui, if stopping { "Stopping ..." } else { "Stop" }, RED, Vec2::new(130.0, 46.0), !stopping) {
                        stop.store(true, Ordering::SeqCst);
                    }
                } else {
                    start = button(ui, "Start", ACCENT, Vec2::new(130.0, 46.0), true);
                }
                ui.add_space(6.0);
                let width = (ui.available_width() - 4.0 * 106.0 - 8.0).max(80.0);
                ui.allocate_ui(Vec2::new(width, 46.0), |ui| {
                    ui.vertical(|ui| {
                        ui.set_width(width);
                        ui.add_space(4.0);
                        let note = if page.note.is_empty() { String::new() } else { format!("   •   {}", page.note) };
                        ui.add(egui::Label::new(RichText::new(format!("{}{}", page.phase, note)).color(MUTED)).truncate());
                        let (r, _) = ui.allocate_exact_size(Vec2::new(width, 8.0), Sense::hover());
                        ui.painter().rect_filled(r, CornerRadius::same(4), INPUT);
                        if page.progress > 0.0 {
                            let mut fill = r;
                            fill.set_width((r.width() * page.progress).max(8.0));
                            ui.painter().rect_filled(fill, CornerRadius::same(4), ACCENT);
                        }
                    });
                });
                let ok = page.rows.iter().filter(|r| r.status == Status::Ok).count();
                let best = page.rows.iter().filter(|r| r.status == Status::Ok).filter_map(|r| r.down).fold(0.0, f64::max);
                stat(ui, "Total IPs", page.total.to_string(), TEXT);
                stat(ui, "Connected", page.rows.len().to_string(), ACCENT);
                stat(ui, "Working", ok.to_string(), GREEN);
                stat(ui, "Best Mbps", if best > 0.0 { format!("{best:.1}") } else { "-".into() }, AMBER);
            });
        });
        if start {
            let ctx = ui.ctx().clone();
            self.start(&ctx);
        }
    }

    fn footer(&mut self, ui: &mut egui::Ui) {
        let page = &mut self.pages[self.current];
        let has = !page.rows.is_empty();
        let mut message = None;
        ui.horizontal(|ui| {
            if page.use_config && button(ui, "Copy Good Configs", GREEN.gamma_multiply(0.8), Vec2::new(170.0, 32.0), has) {
                let good = page.good();
                if let Ok(v) = Vless::parse(&page.link) {
                    ui.ctx().copy_text(good.iter().map(|ip| v.link_for(ip)).collect::<Vec<_>>().join("\r\n"));
                    message = Some(format!("Copied {} configs", good.len()));
                }
            }
            if button(ui, "Copy Good IPs", HOVER, Vec2::new(130.0, 32.0), has) {
                let good = page.good();
                message = Some(format!("Copied {} IPs", good.len()));
                ui.ctx().copy_text(good.join("\r\n"));
            }
            if button(ui, "Export CSV", HOVER, Vec2::new(110.0, 32.0), has) {
                if let Some(path) = rfd::FileDialog::new().set_file_name("results.csv").add_filter("CSV", &["csv"]).save_file() {
                    let opt = |v: Option<f64>| v.map_or(String::new(), |v| format!("{v:.2}"));
                    let mut text = String::from("IP,Status,Ping ms,Delay ms,Down Mbps,Up Mbps\r\n");
                    for i in page.visible() {
                        let r = &page.rows[i];
                        text += &format!("{},{},{},{},{},{}\r\n", r.ip, status_text(r.status), r.ping.map_or(String::new(), |p| p.to_string()), r.delay, opt(r.down), opt(r.up));
                    }
                    message = Some(match std::fs::write(path, text) {
                        Ok(()) => "Saved".into(),
                        Err(e) => e.to_string(),
                    });
                }
            }
            ui.add_space(10.0);
            toggle(ui, "Working only", &mut page.good_only);
        });
        if let Some(m) = message {
            self.say(m);
        }
    }

    fn table(&mut self, ui: &mut egui::Ui) {
        let page = &mut self.pages[self.current];
        let order = page.visible();
        let vless = if page.use_config { Vless::parse(&page.link).ok() } else { None };
        let mut message = None;
        if order.is_empty() {
            let rect = ui.available_rect_before_wrap();
            let text = if page.running.is_some() { "در حال تست ..." } else { "دکمه Start را بزنید؛ نتیجه‌ها اینجا نمایش داده می‌شوند" };
            ui.painter().text(rect.center(), egui::Align2::CENTER_CENTER, fa(text), regular(14.0), MUTED);
            ui.allocate_rect(rect, Sense::hover());
            return;
        }
        let max_speed = page.rows.iter().filter_map(|r| r.down).fold(0.0, f64::max);
        let columns: &[(&str, Sort)] = if page.use_config {
            &[("IP", Sort::Ip), ("Status", Sort::Status), ("Delay", Sort::Delay), ("Download", Sort::Down), ("Upload", Sort::Up)]
        } else {
            &[("IP", Sort::Ip), ("Status", Sort::Status), ("Ping", Sort::Ping), ("TCP", Sort::Delay), ("Download", Sort::Down)]
        };
        let height = ui.available_height();
        let mut sort = page.sort;
        TableBuilder::new(ui)
            .striped(true)
            .sense(Sense::click())
            .cell_layout(Layout::left_to_right(Align::Center))
            .column(Column::remainder().at_least(150.0))
            .column(Column::exact(110.0))
            .column(Column::exact(90.0))
            .column(Column::exact(if page.use_config { 230.0 } else { 90.0 }))
            .column(Column::exact(if page.use_config { 100.0 } else { 230.0 }))
            .column(Column::exact(70.0))
            .max_scroll_height(height - 36.0)
            .header(28.0, |mut header| {
                for (name, key) in columns {
                    header.col(|ui| {
                        let arrow = if sort.0 != *key { "" } else if sort.1 { "  ▲" } else { "  ▼" };
                        let label = egui::Label::new(RichText::new(format!("{name}{arrow}")).font(bold(12.0)).color(MUTED)).sense(Sense::click()).selectable(false);
                        if ui.add(label).clicked() {
                            sort = if sort.0 == *key { (*key, !sort.1) } else { (*key, !matches!(key, Sort::Down | Sort::Up)) };
                        }
                    });
                }
                header.col(|_| {});
            })
            .body(|body| {
                body.rows(30.0, order.len(), |mut line| {
                    let r = &page.rows[order[line.index()]];
                    let ms = |v: Option<u32>| v.map_or("-".to_string(), |v| format!("{v} ms"));
                    line.col(|ui| {
                        ui.label(RichText::new(&r.ip).color(TEXT));
                    });
                    line.col(|ui| pill(ui, r.status));
                    if !page.use_config {
                        line.col(|ui| {
                            ui.label(ms(r.ping));
                        });
                    }
                    line.col(|ui| {
                        ui.label(ms(Some(r.delay)));
                    });
                    line.col(|ui| match r.down {
                        Some(d) => {
                            let (rect, _) = ui.allocate_exact_size(Vec2::new(90.0, 6.0), Sense::hover());
                            ui.painter().rect_filled(rect, CornerRadius::same(3), INPUT);
                            let mut fill = rect;
                            fill.set_width((90.0 * (d / max_speed.max(0.001)) as f32).clamp(0.0, 90.0));
                            ui.painter().rect_filled(fill, CornerRadius::same(3), status_color(r.status));
                            ui.label(format!("{d:.2} Mbps"));
                        }
                        None => {
                            ui.label(RichText::new("-").color(MUTED));
                        }
                    });
                    if page.use_config {
                        line.col(|ui| {
                            ui.label(r.up.map_or("-".to_string(), |u| format!("{u:.2} Mbps")));
                        });
                    }
                    line.col(|ui| {
                        if button(ui, "Copy", HOVER, Vec2::new(56.0, 22.0), true) {
                            let text = vless.as_ref().map_or(r.ip.clone(), |v| v.link_for(&r.ip));
                            ui.ctx().copy_text(text);
                            message = Some(if vless.is_some() { "Config copied" } else { "IP copied" });
                        }
                    });
                });
            });
        page.sort = sort;
        if let Some(m) = message {
            self.say(m);
        }
    }
}

fn status_text(s: Status) -> &'static str {
    match s {
        Status::Connected => "Connected",
        Status::Testing => "Testing",
        Status::Ok => "OK",
        Status::Slow => "Slow",
        Status::Cut => "Cut",
        Status::UpFail => "Upload fail",
        Status::Fail => "Failed",
        Status::Stopped => "Stopped",
    }
}

fn status_color(s: Status) -> Color32 {
    match s {
        Status::Ok => GREEN,
        Status::Connected | Status::Testing => ACCENT,
        Status::Slow | Status::Cut | Status::UpFail => AMBER,
        Status::Fail => RED,
        Status::Stopped => MUTED,
    }
}

fn pill(ui: &mut egui::Ui, status: Status) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(88.0, 21.0), Sense::hover());
    let color = status_color(status);
    ui.painter().rect_filled(rect, CornerRadius::same(10), color.gamma_multiply(0.18));
    ui.painter().text(rect.center(), egui::Align2::CENTER_CENTER, status_text(status), bold(11.0), color);
}

fn setup_style(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    let add = |fonts: &mut egui::FontDefinitions, name: &str, bytes: &'static [u8]| {
        fonts.font_data.insert(name.into(), Arc::new(egui::FontData::from_static(bytes)));
    };
    add(&mut fonts, "vazir", include_bytes!("../assets/Vazirmatn-Regular.ttf"));
    add(&mut fonts, "vazir-bold", include_bytes!("../assets/Vazirmatn-Bold.ttf"));
    fonts.families.entry(egui::FontFamily::Proportional).or_default().insert(0, "vazir".into());
    let mut bold_chain = fonts.families[&egui::FontFamily::Proportional].clone();
    bold_chain.insert(0, "vazir-bold".into());
    fonts.families.insert(egui::FontFamily::Name("bold".into()), bold_chain);
    ctx.set_fonts(fonts);
    ctx.set_theme(egui::Theme::Dark);
    ctx.all_styles_mut(|style| {
        let v = &mut style.visuals;
        v.panel_fill = BG;
        v.window_fill = CARD;
        v.extreme_bg_color = INPUT;
        v.faint_bg_color = Color32::from_rgb(24, 30, 43);
        v.override_text_color = Some(TEXT);
        v.selection.bg_fill = ACCENT.gamma_multiply(0.45);
        v.widgets.inactive.bg_fill = INPUT;
        v.widgets.inactive.weak_bg_fill = INPUT;
        v.widgets.inactive.bg_stroke = Stroke::new(1.0, LINE);
        v.widgets.hovered.weak_bg_fill = HOVER;
        v.widgets.hovered.bg_stroke = Stroke::new(1.0, ACCENT);
        v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, LINE);
        style.spacing.item_spacing = Vec2::new(8.0, 6.0);
        style.spacing.interact_size.y = 26.0;
        style.interaction.selectable_labels = false;
    });
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        for i in 0..2 {
            if let Some(e) = self.pages[i].poll() {
                self.alert = Some(e);
            }
        }
        if let Some(path) = ctx.input(|i| i.raw.dropped_files.first().map(|f| f.path().to_path_buf())) {
            if self.pages[self.current].running.is_none() {
                self.use_file(path);
            }
        }

        let frame = |fill: Color32, x: i8, y: i8| egui::Frame::new().fill(fill).inner_margin(egui::Margin::symmetric(x, y));
        egui::Panel::left("side").exact_size(178.0).resizable(false).frame(frame(SIDE, 12, 14)).show(ui, |ui| self.sidebar(ui));
        egui::Panel::bottom("footer").resizable(false).show_separator_line(false).frame(frame(BG, 18, 10)).show(ui, |ui| self.footer(ui));
        egui::CentralPanel::default().frame(frame(BG, 18, 12)).show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 10.0;
            ui.horizontal(|ui| {
                let (name, about) = if self.current == 0 {
                    ("IP Scan", "پینگ، اتصال TCP و سرعت دانلود، بدون کانفیگ")
                } else {
                    ("Config Test", "هر IP داخل کانفیگ شما قرار می‌گیرد و تست می‌شود")
                };
                ui.label(RichText::new(name).font(bold(21.0)).color(TEXT));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(RichText::new(fa(about)).color(MUTED));
                });
            });
            self.source_card(ui);
            if self.current == 1 {
                self.config_card(ui);
            }
            self.settings_card(ui);
            self.run_card(ui);
            egui::Frame::new().fill(CARD).corner_radius(CornerRadius::same(12)).inner_margin(egui::Margin::same(10)).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.set_min_height(ui.available_height());
                self.table(ui);
            });
        });

        if let Some((text, at)) = &self.toast {
            if at.elapsed().as_secs_f32() < 2.5 {
                egui::Area::new(egui::Id::unique("toast")).anchor(egui::Align2::CENTER_BOTTOM, [0.0, -60.0]).show(&ctx, |ui| {
                    egui::Frame::new().fill(ACCENT).corner_radius(CornerRadius::same(10)).inner_margin(egui::Margin::symmetric(16, 8)).show(ui, |ui| {
                        ui.add(egui::Label::new(RichText::new(text).color(Color32::WHITE).font(bold(13.0))).extend());
                    });
                });
                ctx.request_repaint_after(std::time::Duration::from_millis(300));
            } else {
                self.toast = None;
            }
        }
        if let Some(text) = self.alert.clone() {
            egui::Modal::new(egui::Id::unique("alert")).show(&ctx, |ui| {
                ui.set_width(380.0);
                for line in text.lines() {
                    let persian = line.chars().any(|c| ('\u{600}'..='\u{6ff}').contains(&c));
                    ui.label(if persian { fa(line) } else { line.to_string() });
                }
                ui.add_space(10.0);
                if button(ui, "OK", ACCENT, Vec2::new(90.0, 30.0), true) {
                    self.alert = None;
                }
            });
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        for p in &self.pages {
            if let Some((_, stop)) = &p.running {
                stop.store(true, Ordering::SeqCst);
            }
        }
        self.save_settings();
    }
}

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("IP Tester")
            .with_inner_size([1180.0, 780.0])
            .with_maximized(true)
            .with_min_inner_size([1040.0, 660.0])
            .with_drag_and_drop(true),
        centered: true,
        ..Default::default()
    };
    eframe::run_native("IP Tester", options, Box::new(|cc| Ok(Box::new(App::new(cc)))))
}
