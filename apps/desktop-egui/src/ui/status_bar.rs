//! 状态栏：条目统计 + 右侧偏好控件。

use egui::{Align, Color32, Layout, RichText, Sense, Stroke};
use zex_app::{EncodingSetting, LanguageSetting, Settings, ViewMode};
use zex_core::Entry;

use crate::i18n::{t, Key};
use crate::theme::{palette, Palette};
use crate::ui::context_menu::show_menu_for;
use crate::ui::icons;

use super::format_bytes;

/// 状态栏交互结果。
pub struct StatusOutcome {
    pub open_settings: bool,
    pub changed: bool,
    /// 用户从编码菜单里选了新编码，需要以该编码重开当前归档。
    pub reopen_encoding: Option<EncodingSetting>,
    /// 用户把文件表条目拖进「解压到当前文件夹」投放区。
    pub drop_entries: Option<Vec<String>>,
}

/// 状态栏编码标签的数据。
#[derive(Clone, Copy, Default)]
pub struct EncodingStatus<'a> {
    /// 打开归档时请求的编码标识；`None` 表示交给自动探测。
    pub requested: Option<&'a str>,
    /// 后端**实际使用**的编码标识（探测结果或覆盖值）；归档还没列出时为 `None`。
    pub used: Option<&'a str>,
}

/// 画出状态栏。
pub fn show_status_bar(
    ui: &mut egui::Ui,
    entries: &[Entry],
    encoding: EncodingStatus<'_>,
    archive_open: bool,
    view_mode: &mut ViewMode,
    settings: &mut Settings,
) -> StatusOutcome {
    let p = palette(ui.ctx());
    let mut outcome = StatusOutcome {
        open_settings: false,
        changed: false,
        reopen_encoding: None,
        drop_entries: None,
    };

    ui.allocate_ui_with_layout(
        egui::vec2(ui.available_width(), ui.available_height()),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            let files: Vec<&Entry> = entries.iter().filter(|entry| !entry.is_dir).collect();
            let total = files.iter().filter_map(|entry| entry.size).sum::<u64>();
            let compressed = files
                .iter()
                .filter_map(|entry| entry.compressed)
                .sum::<u64>();

            ui.label(
                RichText::new(format!("{} 个项目", entries.len()))
                    .size(11.5)
                    .strong()
                    .color(p.text),
            );
            ui.label(RichText::new("·").size(11.5).color(p.text2));
            ui.label(
                RichText::new(format!("共 {}", format_bytes(Some(total))))
                    .size(11.5)
                    .color(p.text2),
            );
            ui.label(RichText::new("·").size(11.5).color(p.text2));
            ui.label(
                RichText::new(format!("压缩后 {}", format_bytes(Some(compressed))))
                    .size(11.5)
                    .color(p.text2),
            );

            if archive_open {
                ui.add_space(10.0);
                let dragging = egui::DragAndDrop::has_payload_of_type::<String>(ui.ctx());
                let frame = egui::Frame::default()
                    .fill(if dragging { p.accent_soft } else { p.hover })
                    .stroke(Stroke::new(1.0, if dragging { p.accent } else { p.border }))
                    .corner_radius(5)
                    .inner_margin(egui::Margin::symmetric(8, 2));
                let (inner, payload) = ui.dnd_drop_zone::<String, _>(frame, |ui| {
                    ui.label(
                        RichText::new(t(settings.language, Key::DropExtractHere))
                            .size(11.5)
                            .color(if dragging { p.accent } else { p.text2 }),
                    );
                });
                inner
                    .response
                    .on_hover_text(t(settings.language, Key::DropExtractHint));
                if let Some(path) = payload {
                    outcome.drop_entries = Some(vec![(*path).clone()]);
                }
            }

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let label = match encoding.used {
                    // 显示后端实际使用的编码，并说明它是探测出来的还是手动指定的：
                    // 设置里固定的编码会盖掉自动探测，只看「auto / gbk」分不出是哪一种。
                    Some(used) => {
                        let source = if encoding.requested.is_none() {
                            Key::EncodingSourceAuto
                        } else {
                            Key::EncodingSourceManual
                        };
                        format!(
                            "{}: {} · {}",
                            t(settings.language, Key::EncodingLabel),
                            encoding_name(settings.language, used),
                            t(settings.language, source)
                        )
                    }
                    None => format!(
                        "{}: {}",
                        t(settings.language, Key::EncodingLabel),
                        encoding.requested.unwrap_or("auto")
                    ),
                };
                let response = ui.add(
                    egui::Label::new(RichText::new(label).size(11.5).color(p.text2))
                        .sense(Sense::click()),
                );
                if archive_open {
                    let items = [
                        ("自动", 0),
                        ("UTF-8", 1),
                        ("GBK", 2),
                        ("Big5", 3),
                        ("Shift-JIS", 4),
                        ("CP437", 5),
                    ];
                    if let Some(index) = show_menu_for(&response, &items) {
                        outcome.reopen_encoding = Some(encoding_setting(index));
                    }
                }
                response.on_hover_text("点击切换文件名编码");

                let (rect, response) =
                    ui.allocate_exact_size(egui::vec2(22.0, 22.0), Sense::click());
                if response.hovered() {
                    ui.painter().rect_filled(rect, 5.0, p.hover);
                }
                icons::paint_gear(ui.painter(), rect.shrink(4.0), p.text2);
                if response.clicked() {
                    outcome.open_settings = true;
                }
                response.on_hover_text(t(settings.language, Key::Settings));

                segment(ui, &p, |ui| {
                    // right_to_left 父布局会把子项从右往左排，这里先加「列表」，
                    // 视觉上得到与设置页一致的「树 列表」。
                    if segment_button(
                        ui,
                        &p,
                        t(settings.language, Key::ViewBrowser),
                        *view_mode == ViewMode::Browser,
                    ) {
                        *view_mode = ViewMode::Browser;
                    }
                    if segment_button(
                        ui,
                        &p,
                        t(settings.language, Key::ViewTree),
                        *view_mode == ViewMode::Tree,
                    ) {
                        *view_mode = ViewMode::Tree;
                    }
                });
            });
        },
    );

    outcome
}

/// 编码标识（后端回报的 `"utf-8"`、`"gbk"`…）的显示名；不认识的标识原样显示。
fn encoding_name(language: LanguageSetting, slug: &str) -> &str {
    let key = match slug {
        "utf-8" => Key::EncodingUtf8,
        "gbk" => Key::EncodingGbk,
        "big5" => Key::EncodingBig5,
        "shift-jis" => Key::EncodingShiftJis,
        "cp437" => Key::EncodingCp437,
        _ => return slug,
    };
    t(language, key)
}

fn encoding_setting(index: usize) -> EncodingSetting {
    match index {
        1 => EncodingSetting::Utf8,
        2 => EncodingSetting::Gbk,
        3 => EncodingSetting::Big5,
        4 => EncodingSetting::ShiftJis,
        5 => EncodingSetting::Cp437,
        _ => EncodingSetting::Auto,
    }
}

/// 固定 22px 高的分段按钮；选中项用白色滑块，与设置页的选项组一致。
fn segment_button(ui: &mut egui::Ui, p: &Palette, label: &str, selected: bool) -> bool {
    let base = if selected {
        p.panel
    } else {
        Color32::TRANSPARENT
    };
    let hover = if selected { p.panel } else { p.hover };
    let text = RichText::new(label)
        .size(11.5)
        .color(if selected { p.text } else { p.text2 });

    ui.scope(|ui| {
        let visuals = ui.visuals_mut();
        visuals.widgets.inactive.weak_bg_fill = base;
        visuals.widgets.inactive.bg_fill = base;
        visuals.widgets.inactive.bg_stroke = Stroke::NONE;
        visuals.widgets.hovered.weak_bg_fill = hover;
        visuals.widgets.hovered.bg_fill = hover;
        visuals.widgets.hovered.bg_stroke = Stroke::NONE;
        visuals.widgets.active.weak_bg_fill = hover;
        visuals.widgets.active.bg_fill = hover;
        visuals.widgets.active.bg_stroke = Stroke::NONE;

        ui.add(
            egui::Button::new(text)
                .frame(true)
                .min_size(egui::vec2(0.0, 22.0))
                .corner_radius(5),
        )
        .clicked()
    })
    .inner
}

/// 设置页选项组的紧凑版：灰色底槽 + 白色选中滑块。
fn segment(ui: &mut egui::Ui, p: &Palette, contents: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::default()
        .fill(p.bg)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(7)
        .inner_margin(egui::Margin::symmetric(2, 1))
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            ui.spacing_mut().button_padding = egui::vec2(10.0, 1.0);
            ui.horizontal(contents);
        });
}

#[cfg(test)]
mod tests {
    use egui::{Event, Modifiers, PointerButton, Pos2, Rect};
    use zex_core::{ArcPath, Entry, MtimeKind};

    use super::*;

    fn entry(path: &str) -> Entry {
        Entry {
            path: ArcPath::parse(path).unwrap(),
            size: Some(4),
            compressed: None,
            mtime: None,
            mtime_kind: MtimeKind::Unix,
            is_dir: false,
            encrypted: false,
        }
    }

    #[test]
    fn encoding_label_opens_a_menu_that_survives_a_frame() {
        let entries = vec![entry("a.txt")];
        let ctx = egui::Context::default();
        let mut settings = Settings::default();
        let mut view_mode = ViewMode::Browser;
        let mut render = |events: Vec<Event>| {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(800.0, 400.0))),
                events,
                ..Default::default()
            };
            let output = ctx.run_ui(input, |ui| {
                egui::Panel::bottom("status")
                    .exact_size(36.0)
                    .show(ui, |ui| {
                        let _ = show_status_bar(
                            ui,
                            &entries,
                            EncodingStatus::default(),
                            true,
                            &mut view_mode,
                            &mut settings,
                        );
                    });
            });
            output.drop_without_applying_deltas();
        };

        render(vec![]);

        // 编码标签在状态栏最右侧；从右往左扫描，找到能打开菜单的位置。
        let mut opened = false;
        for x in (700..=795).rev() {
            let pos = egui::pos2(x as f32, 382.0);
            let button = |pressed| Event::PointerButton {
                pos,
                button: PointerButton::Primary,
                pressed,
                modifiers: Modifiers::NONE,
            };
            render(vec![Event::PointerMoved(pos), button(true), button(false)]);
            if egui::Popup::is_any_open(&ctx) {
                opened = true;
                break;
            }
        }
        assert!(opened, "点击编码标签应打开菜单");

        // 下一帧不再点击：菜单必须仍打开，说明 label 的 id 跨帧稳定。
        render(vec![]);
        assert!(egui::Popup::is_any_open(&ctx), "菜单应跨帧保持打开");
    }

    #[test]
    fn dropping_an_entry_on_the_status_bar_returns_it() {
        let entries = vec![entry("a.txt")];
        let ctx = egui::Context::default();
        let mut settings = Settings::default();
        let mut view_mode = ViewMode::Browser;
        let mut frame = |events: Vec<Event>| {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(800.0, 400.0))),
                events,
                ..Default::default()
            };
            egui::DragAndDrop::set_payload(&ctx, "a.txt".to_owned());
            let mut dropped = None;
            let output = ctx.run_ui(input, |ui| {
                egui::Panel::bottom("status")
                    .exact_size(36.0)
                    .show(ui, |ui| {
                        dropped = show_status_bar(
                            ui,
                            &entries,
                            EncodingStatus::default(),
                            true,
                            &mut view_mode,
                            &mut settings,
                        )
                        .drop_entries;
                    });
            });
            output.drop_without_applying_deltas();
            dropped
        };

        // 布局受字体度量影响；沿状态栏扫描，找到接受投放的位置。
        for x in (100..=800).step_by(10) {
            let pos = egui::pos2(x as f32, 382.0);
            let button = |pressed| Event::PointerButton {
                pos,
                button: PointerButton::Primary,
                pressed,
                modifiers: Modifiers::NONE,
            };
            frame(vec![Event::PointerMoved(pos), button(true)]);
            if let Some(paths) = frame(vec![Event::PointerMoved(pos), button(false)]) {
                assert_eq!(paths, vec!["a.txt".to_owned()]);
                return;
            }
        }
        panic!("status bar drop zone never received the payload");
    }

    /// 渲染一帧状态栏，返回其中画出的全部文字。
    fn rendered_text(language: LanguageSetting, encoding: EncodingStatus<'_>) -> String {
        let entries = vec![entry("a.txt")];
        let ctx = egui::Context::default();
        let mut settings = Settings {
            language,
            ..Settings::default()
        };
        let mut view_mode = ViewMode::Browser;
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(800.0, 400.0))),
            ..Default::default()
        };
        let output = ctx.run_ui(input, |ui| {
            egui::Panel::bottom("status")
                .exact_size(36.0)
                .show(ui, |ui| {
                    let _ = show_status_bar(
                        ui,
                        &entries,
                        encoding,
                        true,
                        &mut view_mode,
                        &mut settings,
                    );
                });
        });
        let text = output
            .shapes
            .iter()
            .filter_map(|clipped| match &clipped.shape {
                egui::Shape::Text(text) => Some(text.galley.text()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join(" | ");
        output.drop_without_applying_deltas();
        text
    }

    /// 设置里固定的编码会盖掉自动探测，只显示「auto / gbk」分不出当前是不是
    /// 探测出来的结果。标签必须显示后端**实际使用**的编码，并说明来源。
    #[test]
    fn encoding_label_reports_the_encoding_actually_used_and_its_origin() {
        let detected = rendered_text(
            LanguageSetting::ZhCn,
            EncodingStatus {
                requested: None,
                used: Some("utf-8"),
            },
        );
        assert!(detected.contains("编码: UTF-8 · 自动探测"), "{detected}");

        let forced = rendered_text(
            LanguageSetting::ZhCn,
            EncodingStatus {
                requested: Some("gbk"),
                used: Some("gbk"),
            },
        );
        assert!(forced.contains("编码: GBK · 手动指定"), "{forced}");

        let english = rendered_text(
            LanguageSetting::En,
            EncodingStatus {
                requested: None,
                used: Some("utf-8"),
            },
        );
        assert!(
            english.contains("Encoding: UTF-8 · Auto-detected"),
            "{english}"
        );
    }

    /// 后端回报的每一种编码标识都要有显示名（标识与 `zex_app::encoding_slug`
    /// 的取值一一对应）。
    #[test]
    fn every_encoding_slug_has_a_display_name() {
        use zex_core::encoding::Encoding;

        for (encoding, key) in [
            (Encoding::Utf8, Key::EncodingUtf8),
            (Encoding::Gbk, Key::EncodingGbk),
            (Encoding::Big5, Key::EncodingBig5),
            (Encoding::ShiftJis, Key::EncodingShiftJis),
            (Encoding::Cp437, Key::EncodingCp437),
        ] {
            let slug = zex_app::encoding_slug(encoding);
            assert_eq!(
                encoding_name(LanguageSetting::ZhCn, slug),
                t(LanguageSetting::ZhCn, key),
                "{slug}"
            );
            assert_eq!(
                encoding_name(LanguageSetting::En, slug),
                t(LanguageSetting::En, key),
                "{slug}"
            );
        }
        assert_eq!(encoding_name(LanguageSetting::ZhCn, "koi8-r"), "koi8-r");
    }
}
