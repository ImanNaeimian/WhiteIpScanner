use crate::fa::fa;
use eframe::egui::{self, Align2, Color32, CornerRadius, CursorIcon, FontFamily, FontId, Sense, Stroke, StrokeKind, Ui, Vec2};

pub const BG: Color32 = Color32::from_rgb(11, 14, 20);
pub const SIDE: Color32 = Color32::from_rgb(17, 21, 30);
pub const CARD: Color32 = Color32::from_rgb(21, 26, 37);
pub const INPUT: Color32 = Color32::from_rgb(13, 16, 24);
pub const HOVER: Color32 = Color32::from_rgb(31, 38, 54);
pub const LINE: Color32 = Color32::from_rgb(38, 46, 65);
pub const TEXT: Color32 = Color32::from_rgb(232, 236, 246);
pub const MUTED: Color32 = Color32::from_rgb(133, 143, 168);
pub const ACCENT: Color32 = Color32::from_rgb(88, 128, 255);
pub const GREEN: Color32 = Color32::from_rgb(52, 201, 128);
pub const AMBER: Color32 = Color32::from_rgb(235, 174, 66);
pub const RED: Color32 = Color32::from_rgb(236, 96, 92);

pub fn bold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("bold".into()))
}
pub fn regular(size: f32) -> FontId {
    FontId::new(size, FontFamily::Proportional)
}

pub fn card<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    egui::Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0, LINE))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(egui::Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

/// English title on the left, Persian hint on the right.
pub fn title(ui: &mut Ui, en: &str, hint: &str) {
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new(en).font(bold(14.0)).color(TEXT));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(egui::RichText::new(fa(hint)).font(regular(12.0)).color(MUTED));
        });
    });
    ui.add_space(2.0);
}

pub fn button(ui: &mut Ui, text: &str, fill: Color32, size: Vec2, enabled: bool) -> bool {
    let (rect, response) = ui.allocate_exact_size(size, if enabled { Sense::click() } else { Sense::hover() });
    let color = if !enabled {
        HOVER
    } else if response.hovered() {
        fill.gamma_multiply(1.18)
    } else {
        fill
    };
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(9), color);
    painter.text(rect.center(), Align2::CENTER_CENTER, text, bold(13.0), if enabled { Color32::WHITE } else { MUTED });
    enabled && response.on_hover_cursor(CursorIcon::PointingHand).clicked()
}

/// Source chips: a name with a small caption under it.
pub fn chips(ui: &mut Ui, items: &[(&str, &str)], selected: &mut usize) {
    let gap = 8.0;
    let width = (ui.available_width() - gap * (items.len() as f32 - 1.0)) / items.len() as f32;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = gap;
        for (i, (name, caption)) in items.iter().enumerate() {
            let (rect, response) = ui.allocate_exact_size(Vec2::new(width, 46.0), Sense::click());
            let on = *selected == i;
            let painter = ui.painter();
            let fill = if on { ACCENT.gamma_multiply(0.22) } else if response.hovered() { HOVER } else { INPUT };
            painter.rect_filled(rect, CornerRadius::same(10), fill);
            painter.rect_stroke(rect, CornerRadius::same(10), Stroke::new(1.0, if on { ACCENT } else { LINE }), StrokeKind::Inside);
            painter.text(rect.center() - Vec2::new(0.0, 8.0), Align2::CENTER_CENTER, name, bold(13.0), if on { TEXT } else { MUTED });
            painter.text(rect.center() + Vec2::new(0.0, 10.0), Align2::CENTER_CENTER, caption, regular(10.5), MUTED);
            if response.on_hover_cursor(CursorIcon::PointingHand).clicked() {
                *selected = i;
            }
        }
    });
}

pub fn toggle(ui: &mut Ui, label: &str, value: &mut bool) {
    ui.horizontal(|ui| {
        let (rect, response) = ui.allocate_exact_size(Vec2::new(38.0, 21.0), Sense::click());
        if response.on_hover_cursor(CursorIcon::PointingHand).clicked() {
            *value = !*value;
        }
        let t = ui.ctx().animate_bool(ui.scope_id().with(label), *value);
        let painter = ui.painter();
        painter.rect_filled(rect, CornerRadius::same(10), if *value { ACCENT } else { LINE });
        let x = rect.left() + 10.5 + t * 17.0;
        painter.circle_filled(egui::pos2(x, rect.center().y), 7.5, Color32::WHITE);
        ui.label(egui::RichText::new(label).color(TEXT));
    });
}

/// Caption above a draggable / typeable number.
pub fn number(ui: &mut Ui, label: &str, value: &mut usize, min: usize, max: usize, enabled: bool) {
    let help = match label {
        "IP count" => "چند IP تصادفی از لیست انتخاب شود",
        "Speed top" => "چند IP برتر تست سرعت شوند",
        "Parallel" => "تعداد تست سرعت هم‌زمان",
        "Seconds / IP" => "حداکثر زمان دانلود برای هر IP",
        _ => "پورت اتصال",
    };
    let response = ui.vertical(|ui| {
        ui.label(egui::RichText::new(label).font(regular(11.5)).color(MUTED));
        ui.add_enabled_ui(enabled, |ui| {
            ui.add_sized([78.0, 28.0], egui::DragValue::new(value).range(min..=max).speed(1.0));
        });
    });
    response.response.on_hover_text(fa(help));
}

pub fn stat(ui: &mut Ui, label: &str, value: String, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(98.0, 46.0), Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(9), INPUT);
    painter.text(rect.center() - Vec2::new(0.0, 8.0), Align2::CENTER_CENTER, value, bold(16.0), color);
    painter.text(rect.center() + Vec2::new(0.0, 12.0), Align2::CENTER_CENTER, label, regular(10.5), MUTED);
}

pub fn nav(ui: &mut Ui, text: &str, caption: &str, on: bool) -> bool {
    let (rect, response) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 52.0), Sense::click());
    let painter = ui.painter();
    if on || response.hovered() {
        painter.rect_filled(rect, CornerRadius::same(10), if on { ACCENT.gamma_multiply(0.25) } else { HOVER });
    }
    if on {
        let bar = egui::Rect::from_min_size(rect.left_top() + Vec2::new(0.0, 12.0), Vec2::new(3.0, 28.0));
        painter.rect_filled(bar, CornerRadius::same(2), ACCENT);
    }
    let x = rect.left() + 16.0;
    painter.text(egui::pos2(x, rect.center().y - 8.0), Align2::LEFT_CENTER, text, bold(13.5), if on { TEXT } else { MUTED });
    painter.text(egui::pos2(x, rect.center().y + 11.0), Align2::LEFT_CENTER, fa(caption), regular(11.0), MUTED);
    response.on_hover_cursor(CursorIcon::PointingHand).clicked()
}
