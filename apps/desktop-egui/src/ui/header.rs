//! 标题栏 + 操作栏：标题行放品牌、归档名与窗口按钮，操作按钮单独一行。
//! 视觉对齐原 React UI。

use egui::{Align, Button, Color32, Layout, RichText, Sense, Stroke};
use zex_app::LanguageSetting;

use crate::i18n::{t, Key};
use crate::theme::{palette, Palette};
use crate::ui::icons;

/// 标题行高度。
const TITLE_ROW_HEIGHT: f32 = 40.0;
/// 操作栏高度：从分隔线到面板底部，按钮在其中垂直居中。
const TOOLBAR_ROW_HEIGHT: f32 = 50.0;
/// 窗口按钮宽度。
const WINDOW_BUTTON_WIDTH: f32 = 46.0;

/// 顶部面板的高度：标题行 + 操作栏。
pub const HEADER_HEIGHT: f32 = TITLE_ROW_HEIGHT + TOOLBAR_ROW_HEIGHT;

/// 标题栏的动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderAction {
    None,
    Open,
    Extract,
    Compress,
    AddToArchive,
    Rename,
    Delete,
    Minimize,
    Maximize,
    Close,
}

/// 渲染标题栏所需的只读状态。
pub struct HeaderState<'a> {
    pub brand: &'a str,
    pub language: LanguageSetting,
    pub archive_name: Option<&'a str>,
    pub can_open: bool,
    pub can_extract: bool,
    pub can_append: bool,
    /// 当前归档支持原地编辑（ZIP / 7z / TAR.GZ / TAR 且未加密、无任务）。
    pub can_edit: bool,
    pub has_selection: bool,
    pub edit_tooltip: Option<&'a str>,
}

/// 画出标题行与操作栏，返回用户动作。
pub fn show_header(ui: &mut egui::Ui, state: &HeaderState<'_>) -> HeaderAction {
    let p = palette(ui.ctx());
    let mut action = HeaderAction::None;
    let width = ui.available_width();
    let top = ui.cursor().top();
    // 两行之间不留间距，分隔线就是它们的交界；
    // 这样按钮到分隔线的距离才等于它到面板底部的距离。
    ui.spacing_mut().item_spacing.y = 0.0;

    // 标题行：品牌 + 归档名 + 窗口按钮。
    ui.allocate_ui_with_layout(
        egui::vec2(width, TITLE_ROW_HEIGHT),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            // 品牌：27px 圆角方块 + 名称。
            let (mark_rect, _) = ui.allocate_exact_size(egui::vec2(27.0, 27.0), Sense::hover());
            ui.painter().rect_filled(mark_rect, 7.0, p.accent);
            icons::paint_archive_mark(ui.painter(), mark_rect.shrink(6.0), p.accent_contrast);
            ui.add_space(2.0);
            let brand = ui.add(
                egui::Label::new(RichText::new(state.brand).size(14.0).strong().color(p.text))
                    .sense(Sense::drag()),
            );
            begin_window_drag(&brand);

            if let Some(name) = state.archive_name {
                ui.add_space(8.0);
                // 标题只用窗口按钮左侧的空间，过长时尾部省略，悬停时 Label 自带完整文本的提示；
                // 窗口按钮因此始终留在最右。
                let title_width = space_before_window_buttons(ui);
                let title = ui
                    .allocate_ui_with_layout(
                        egui::vec2(title_width, TITLE_ROW_HEIGHT),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.add(
                                egui::Label::new(RichText::new(name).size(12.5).color(p.text2))
                                    .truncate()
                                    .sense(Sense::drag()),
                            )
                        },
                    )
                    .inner;
                begin_window_drag(&title);
            }

            // 标题与窗口按钮之间的空白是拖拽区。
            let drag_width = space_before_window_buttons(ui);
            let (_drag_rect, drag_response) =
                ui.allocate_exact_size(egui::vec2(drag_width, TITLE_ROW_HEIGHT), Sense::drag());
            begin_window_drag(&drag_response);

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if window_button(ui, &p, WindowGlyph::Close).clicked() {
                    action = HeaderAction::Close;
                }
                if window_button(ui, &p, WindowGlyph::Maximize).clicked() {
                    action = HeaderAction::Maximize;
                }
                if window_button(ui, &p, WindowGlyph::Minimize).clicked() {
                    action = HeaderAction::Minimize;
                }
            });
        },
    );
    // 标题行与操作栏之间的分隔线，贯穿整个窗口宽度（内容区的左右边距之外也画）。
    ui.painter().hline(
        ui.clip_rect().x_range(),
        top + TITLE_ROW_HEIGHT,
        Stroke::new(1.0, p.border),
    );

    // 操作栏：归档与条目操作，单独一行。
    ui.allocate_ui_with_layout(
        egui::vec2(width, TOOLBAR_ROW_HEIGHT),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            if zx_button(ui, &p, t(state.language, Key::Open), false, state.can_open).clicked() {
                action = HeaderAction::Open;
            }
            if zx_button(
                ui,
                &p,
                t(state.language, Key::Extract),
                true,
                state.can_extract,
            )
            .clicked()
            {
                action = HeaderAction::Extract;
            }
            if zx_button(ui, &p, t(state.language, Key::Compress), false, true).clicked() {
                action = HeaderAction::Compress;
            }
            let append = zx_button(ui, &p, t(state.language, Key::Add), false, state.can_append);
            if append.clicked() {
                action = HeaderAction::AddToArchive;
            } else if !state.can_append {
                append.on_hover_text(t(state.language, Key::AppendUnsupported));
            }
            let edit_enabled = state.can_edit && state.has_selection;
            let rename = zx_button(ui, &p, t(state.language, Key::Rename), false, edit_enabled);
            if rename.clicked() {
                action = HeaderAction::Rename;
            } else if let Some(tooltip) = state.edit_tooltip {
                rename.on_hover_text(tooltip);
            }
            let delete = zx_button(ui, &p, t(state.language, Key::Delete), false, edit_enabled);
            if delete.clicked() {
                action = HeaderAction::Delete;
            } else if let Some(tooltip) = state.edit_tooltip {
                delete.on_hover_text(tooltip);
            }
        },
    );

    action
}

/// 当前光标到窗口按钮左侧还有多少宽度，已扣掉窗口按钮与一个按钮间距。
fn space_before_window_buttons(ui: &egui::Ui) -> f32 {
    (ui.available_width() - window_controls_width(ui) - ui.spacing().item_spacing.x).max(0.0)
}

/// 三个窗口按钮占的宽度（含按钮间距）。
fn window_controls_width(ui: &egui::Ui) -> f32 {
    WINDOW_BUTTON_WIDTH * 3.0 + ui.spacing().item_spacing.x * 2.0
}

/// 无边框窗口的原生拖动：释放鼠标捕获后发送 `WM_NCLBUTTONDOWN` + `HTCAPTION`。
pub(crate) fn begin_window_drag(response: &egui::Response) {
    if !response.drag_started() {
        return;
    }

    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetActiveWindow, ReleaseCapture};
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            SendMessageW, HTCAPTION, WM_NCLBUTTONDOWN,
        };

        unsafe {
            ReleaseCapture();
            SendMessageW(GetActiveWindow(), WM_NCLBUTTONDOWN, HTCAPTION as usize, 0);
        }
    }
}

/// 原 UI 的 `.zx-button`：30px 高、1px 边框、6px 圆角。
fn zx_button(
    ui: &mut egui::Ui,
    p: &Palette,
    label: &str,
    primary: bool,
    enabled: bool,
) -> egui::Response {
    let (base, hover, pressed, text, stroke) = if primary {
        (
            p.accent,
            p.accent_hover,
            p.accent_hover,
            p.accent_contrast,
            Stroke::NONE,
        )
    } else {
        (
            Color32::TRANSPARENT,
            p.hover,
            p.accent_soft,
            p.text,
            Stroke::new(1.0, p.border),
        )
    };

    ui.scope(|ui| {
        let visuals = ui.visuals_mut();
        visuals.widgets.inactive.weak_bg_fill = base;
        visuals.widgets.inactive.bg_fill = base;
        visuals.widgets.inactive.bg_stroke = stroke;
        visuals.widgets.hovered.weak_bg_fill = hover;
        visuals.widgets.hovered.bg_fill = hover;
        visuals.widgets.hovered.bg_stroke = stroke;
        visuals.widgets.active.weak_bg_fill = pressed;
        visuals.widgets.active.bg_fill = pressed;
        visuals.widgets.active.bg_stroke = stroke;

        ui.add_enabled(
            enabled,
            Button::new(RichText::new(label).size(13.0).color(text))
                .min_size(egui::vec2(0.0, 30.0))
                .corner_radius(6),
        )
    })
    .inner
}

/// 窗口按钮的三种图形。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WindowGlyph {
    Minimize,
    Maximize,
    Close,
}

/// 46px 宽的窗口按钮，铺满标题行高度。
fn window_button(ui: &mut egui::Ui, p: &Palette, glyph: WindowGlyph) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(
        egui::vec2(WINDOW_BUTTON_WIDTH, TITLE_ROW_HEIGHT),
        Sense::click(),
    );
    let close = glyph == WindowGlyph::Close;
    let color = if response.hovered() {
        if close {
            Color32::WHITE
        } else {
            p.text
        }
    } else {
        p.text2
    };
    if response.hovered() {
        let fill = if close { p.danger } else { p.hover };
        ui.painter().rect_filled(rect, 0.0, fill);
    }
    match glyph {
        WindowGlyph::Minimize => icons::paint_minimize(ui.painter(), rect, color),
        WindowGlyph::Maximize => icons::paint_maximize(ui.painter(), rect, color),
        WindowGlyph::Close => icons::paint_close(ui.painter(), rect, color),
    }
    response
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use egui::{Event, Modifiers, PointerButton, Pos2, Rect};
    use zex_app::{LanguageSetting, ThemeSetting};

    use super::*;
    use crate::theme::apply_theme;

    /// 主窗口默认宽度。
    const WIDTH: f32 = 1000.0;
    /// 顶部面板的左右内边距，与 `app.rs` 一致。
    const SIDE_MARGIN: f32 = 14.0;
    /// 窗口按钮区（含内边距与间距）的宽度，扫描操作按钮时避开。
    const WINDOW_CONTROLS: f32 = 240.0;
    /// 扫描步长；必须小于最窄的按钮，避免漏点。
    const STEP: f32 = 4.0;

    fn header_state(archive_name: &str) -> HeaderState<'_> {
        HeaderState {
            brand: "方寸",
            language: LanguageSetting::ZhCn,
            archive_name: Some(archive_name),
            can_open: true,
            can_extract: true,
            can_append: true,
            can_edit: true,
            has_selection: true,
            edit_tooltip: None,
        }
    }

    fn styled_ctx() -> egui::Context {
        let ctx = egui::Context::default();
        apply_theme(&ctx, ThemeSetting::Light);
        ctx
    }

    thread_local! {
        /// 每个测试线程自己的时钟，保证传给 egui 的时间单调递增。
        static CLOCK: Cell<f64> = const { Cell::new(0.0) };
    }

    /// 画一帧标题栏：时间先推进 `advance` 秒，返回 egui 输出与这一帧触发的动作。
    fn frame(
        ctx: &egui::Context,
        archive_name: &str,
        events: Vec<Event>,
        advance: f64,
    ) -> (egui::FullOutput, Option<HeaderAction>) {
        let time = CLOCK.with(|clock| {
            let now = clock.get() + advance;
            clock.set(now);
            now
        });
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(WIDTH, 640.0))),
            events,
            time: Some(time),
            ..Default::default()
        };
        let mut action = None;
        let output = ctx.run_ui(input, |ui| {
            egui::Panel::top("zx-header")
                .exact_size(HEADER_HEIGHT)
                .frame(
                    egui::Frame::default()
                        .inner_margin(egui::Margin::symmetric(SIDE_MARGIN as i8, 0)),
                )
                .show(ui, |ui| {
                    let found = show_header(ui, &header_state(archive_name));
                    if found != HeaderAction::None {
                        action = Some(found);
                    }
                });
        });
        (output, action)
    }

    /// 在 `pos` 按下再松开，返回标题栏在这两帧里触发的动作。
    fn click_at(ctx: &egui::Context, archive_name: &str, pos: Pos2) -> Option<HeaderAction> {
        let press = |pressed| Event::PointerButton {
            pos,
            button: PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        };
        let frames = [
            vec![Event::PointerMoved(pos), press(true)],
            vec![press(false)],
        ];
        let mut action = None;
        for events in frames {
            let (output, found) = frame(ctx, archive_name, events, 1.0 / 60.0);
            output.drop_without_applying_deltas();
            if found.is_some() {
                action = found;
            }
        }
        action
    }

    /// 关闭按钮所在的高度：在最右侧逐行点击，取第一次点到关闭的那一行。
    fn close_button_row(ctx: &egui::Context, archive_name: &str) -> Option<f32> {
        let x = WIDTH - SIDE_MARGIN - 20.0;
        let mut y = 4.0;
        while y < HEADER_HEIGHT - 4.0 {
            if click_at(ctx, archive_name, egui::pos2(x, y)) == Some(HeaderAction::Close) {
                return Some(y);
            }
            y += STEP;
        }
        None
    }

    /// 从窗口右缘往左逐点点击 `y` 行，返回碰到的动作（相邻的相同动作合并）。
    fn actions_from_right_edge(
        ctx: &egui::Context,
        archive_name: &str,
        y: f32,
    ) -> Vec<HeaderAction> {
        let mut actions = Vec::new();
        let mut x = WIDTH - SIDE_MARGIN - 4.0;
        while x > WIDTH - WINDOW_CONTROLS {
            if let Some(action) = click_at(ctx, archive_name, egui::pos2(x, y)) {
                if actions.last() != Some(&action) {
                    actions.push(action);
                }
            }
            x -= STEP;
        }
        actions
    }

    fn is_toolbar_button(action: Option<HeaderAction>) -> bool {
        matches!(
            action,
            Some(
                HeaderAction::Open
                    | HeaderAction::Extract
                    | HeaderAction::Compress
                    | HeaderAction::AddToArchive
                    | HeaderAction::Rename
                    | HeaderAction::Delete
            )
        )
    }

    /// 回归：标题再长，三个窗口按钮也必须留在窗口内且各自可点。
    #[test]
    fn window_buttons_stay_clickable_under_an_overlong_title() {
        let ctx = styled_ctx();
        let archive_name = "很长的归档名".repeat(40);

        // 标题被截断在窗口内，没有哪段文字画出窗口右缘。
        // 先收集再断言：带着未处理的输出 panic 会在析构时二次 panic。
        let (output, _) = frame(&ctx, &archive_name, vec![], 0.0);
        let mut overflowing = Vec::new();
        for shape in &output.shapes {
            if let egui::Shape::Text(text) = &shape.shape {
                let right = text.galley.rect.translate(text.pos.to_vec2()).right();
                if right > WIDTH {
                    overflowing.push(text.galley.text().chars().take(12).collect::<String>());
                }
            }
        }
        output.drop_without_applying_deltas();
        assert!(
            overflowing.is_empty(),
            "文字越出了窗口右缘：{overflowing:?}"
        );

        let y = close_button_row(&ctx, &archive_name).expect("超长标题下关闭按钮仍在窗口内");
        assert_eq!(
            actions_from_right_edge(&ctx, &archive_name, y),
            vec![
                HeaderAction::Close,
                HeaderAction::Maximize,
                HeaderAction::Minimize
            ],
        );
    }

    /// 标题被截断后，悬停仍能看到完整的文件名。
    #[test]
    fn truncated_title_shows_the_full_name_on_hover() {
        let ctx = styled_ctx();
        let archive_name = "很长的归档名".repeat(40);
        // `Galley::text()` 始终是原始全文，是否被省略要看 `elided`。
        let draws_name = |output: &egui::FullOutput, elided: bool| {
            output.shapes.iter().any(|shape| {
                matches!(&shape.shape,
                    egui::Shape::Text(text)
                    if text.galley.text() == archive_name && text.galley.elided == elided)
            })
        };

        // 指针不在标题栏上时，标题本身必须是截断的，不能原样画出完整文件名。
        let away = egui::pos2(500.0, 300.0);
        let (output, _) = frame(&ctx, &archive_name, vec![Event::PointerMoved(away)], 0.0);
        let title_elided = draws_name(&output, true);
        output.drop_without_applying_deltas();
        assert!(title_elided, "超长标题应被截断，而不是原样画出完整文件名");

        // 悬停在标题上（标题紧跟在品牌右侧）。提示只对「静止」的指针显示，
        // 而 egui 用最近几帧的位置历史判断静止，所以要多停几帧。
        let pos = egui::pos2(150.0, 20.0);
        frame(&ctx, &archive_name, vec![Event::PointerMoved(pos)], 0.0)
            .0
            .drop_without_applying_deltas();
        let mut full_name_shown = false;
        for _ in 0..4 {
            let (output, _) = frame(&ctx, &archive_name, vec![], 1.0);
            full_name_shown = draws_name(&output, false);
            output.drop_without_applying_deltas();
        }
        assert!(full_name_shown, "悬停被截断的标题应显示完整文件名");
    }

    /// 操作按钮单独占一行，不再和窗口按钮同排。
    #[test]
    fn toolbar_buttons_sit_on_their_own_row() {
        let ctx = styled_ctx();
        let archive_name = "归档.zip";
        let toolbar = [
            HeaderAction::Open,
            HeaderAction::Extract,
            HeaderAction::Compress,
            HeaderAction::AddToArchive,
            HeaderAction::Rename,
            HeaderAction::Delete,
        ];

        let title_row = close_button_row(&ctx, archive_name).expect("关闭按钮应在窗口内");

        // 窗口按钮所在行的左侧只有品牌和标题，点到哪里都不该触发操作。
        let mut x = SIDE_MARGIN + 6.0;
        while x < WIDTH - WINDOW_CONTROLS {
            let action = click_at(&ctx, archive_name, egui::pos2(x, title_row));
            assert!(
                !is_toolbar_button(action),
                "标题行不该出现操作按钮：{action:?}（x = {x}）"
            );
            x += STEP;
        }

        // 另一行上能点到全部六个操作按钮。
        let mut y = 4.0;
        while y < HEADER_HEIGHT - 4.0 {
            let mut seen = Vec::new();
            let mut x = SIDE_MARGIN + 6.0;
            while x < WIDTH - WINDOW_CONTROLS {
                if let Some(action) = click_at(&ctx, archive_name, egui::pos2(x, y)) {
                    if !seen.contains(&action) {
                        seen.push(action);
                    }
                }
                x += STEP;
            }
            if toolbar.iter().all(|button| seen.contains(button)) {
                return;
            }
            y += STEP;
        }
        panic!("没有哪一行能点到全部操作按钮");
    }

    /// 标题行与操作栏之间有一条贯穿整个窗口宽度的分隔线，两行才不会连成一片。
    #[test]
    fn a_separator_is_drawn_between_the_title_row_and_the_toolbar() {
        let ctx = styled_ctx();
        let (output, _) = frame(&ctx, "归档.zip", vec![], 0.0);
        let separator = output.shapes.iter().any(|shape| match &shape.shape {
            egui::Shape::LineSegment { points, .. } => {
                let [left, right] = points;
                left.y == right.y
                    && (left.y - TITLE_ROW_HEIGHT).abs() < 0.5
                    && left.x <= 0.5
                    && right.x >= WIDTH - 0.5
            }
            _ => false,
        });
        output.drop_without_applying_deltas();
        assert!(separator, "标题行与操作栏之间应有一条横贯的分隔线");
    }

    /// 操作栏按钮在分隔线与面板底部之间垂直居中。
    ///
    /// 量的是按钮画出来的矩形：egui 的点击判定范围比可见矩形略大，不能拿来量位置。
    #[test]
    fn toolbar_buttons_are_vertically_centered_below_the_separator() {
        let ctx = styled_ctx();
        let (output, _) = frame(&ctx, "归档.zip", vec![], 0.0);
        // 「打开」是操作栏最左边的按钮。
        let open = output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Rect(rect)
                    if rect.rect.top() >= TITLE_ROW_HEIGHT && rect.rect.height() >= 20.0 =>
                {
                    Some(rect.rect)
                }
                _ => None,
            })
            .min_by(|a, b| a.left().total_cmp(&b.left()));
        let (top, bottom) = open
            .map(|rect| (rect.top(), rect.bottom()))
            .expect("操作栏里应有「打开」按钮");
        let center = (top + bottom) / 2.0;
        let toolbar_center = (TITLE_ROW_HEIGHT + HEADER_HEIGHT) / 2.0;
        output.drop_without_applying_deltas();
        assert!(
            (center - toolbar_center).abs() <= 0.5,
            "「打开」画在 y {top}..{bottom}，中心 {center}；操作栏中线在 {toolbar_center}"
        );
    }
}
