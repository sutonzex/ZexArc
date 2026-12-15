//! 表格行与状态栏的上下文菜单。

use egui::{Id, LayerId, Pos2, Response, RichText};

use crate::theme::{palette, Palette};

/// 在指定屏幕位置画出上下文菜单；返回被点中的项下标。
pub fn show_context_menu(
    ctx: &egui::Context,
    position: Pos2,
    items: &[(&str, usize)],
) -> Option<usize> {
    let p = palette(ctx);
    let mut chosen = None;

    egui::Popup::new(
        Id::unique("zx-context-menu"),
        ctx.clone(),
        position,
        LayerId::background(),
    )
    .show(|ui| {
        ui.set_min_width(160.0);
        ui.set_min_height(0.0);
        chosen = show_items(ui, &p, items);
    });

    chosen
}

/// 以按钮为锚点显示菜单，点击按钮开关、点击外部或选中项后关闭。
///
/// **必须每帧调用**：`Popup` 把开关状态记在 egui memory 里；只在
/// `clicked()` 为真的那一帧调用，菜单只会闪一帧、无法选中任何项。
pub fn show_menu_for(button_response: &Response, items: &[(&str, usize)]) -> Option<usize> {
    let p = palette(&button_response.ctx);
    let mut chosen = None;

    egui::Popup::menu(button_response).show(|ui| {
        ui.set_min_width(160.0);
        ui.set_min_height(0.0);
        chosen = show_items(ui, &p, items);
    });

    chosen
}

/// 画出一列菜单项，返回被点中的项下标。
fn show_items(ui: &mut egui::Ui, p: &Palette, items: &[(&str, usize)]) -> Option<usize> {
    let mut chosen = None;
    for &(label, index) in items {
        let clicked = ui
            .add(
                egui::Button::new(RichText::new(label).size(12.5).color(p.text))
                    .corner_radius(4)
                    .min_size(egui::vec2(0.0, 30.0)),
            )
            .clicked();
        if clicked {
            chosen = Some(index);
        }
    }
    chosen
}

#[cfg(test)]
mod tests {
    use egui::{Event, Modifiers, PointerButton, Pos2, Rect};

    use super::*;

    /// 修复回归：菜单必须跨帧保持打开，否则点击编码标签后菜单只闪一帧。
    #[test]
    fn menu_stays_open_across_frames_and_reports_the_choice() {
        let ctx = egui::Context::default();
        let items = [("自动", 0), ("UTF-8", 1), ("GBK", 2)];

        let frame = |events: Vec<Event>| {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(400.0, 300.0))),
                events,
                ..Default::default()
            };
            let mut chosen = None;
            let mut button_id = None;
            let output = ctx.run_ui(input, |ui| {
                let response = ui.add(egui::Button::new("编码").min_size(egui::vec2(80.0, 30.0)));
                button_id = Some(response.id);
                chosen = show_menu_for(&response, &items);
            });
            output.drop_without_applying_deltas();
            (chosen, button_id.expect("button response"))
        };

        let button_pos = egui::pos2(40.0, 15.0);
        let click = |pressed| Event::PointerButton {
            pos: button_pos,
            button: PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        };

        // 首帧建立布局。
        frame(vec![]);
        // 点击按钮打开菜单。
        let (_, button_id) = frame(vec![
            Event::PointerMoved(button_pos),
            click(true),
            click(false),
        ]);
        let popup_id = button_id.with("popup");
        assert!(
            egui::Popup::is_id_open(&ctx, popup_id),
            "菜单应在点击按钮后打开"
        );

        // 下一帧不再点击按钮：菜单仍应保持打开。
        let (chosen, _) = frame(vec![]);
        assert!(chosen.is_none());
        assert!(
            egui::Popup::is_id_open(&ctx, popup_id),
            "菜单应跨帧保持打开"
        );

        // 点击菜单第一项「自动」。
        let menu_rect = ctx
            .read_response(popup_id)
            .expect("菜单应有可交互区域")
            .rect;
        // 菜单覆盖在按钮上，取按钮宽度之外的横坐标，避免点击被底层按钮抢走。
        // 第一项在菜单 rect 顶部内边距之下（约 y+37..67）。
        let item_pos = menu_rect.left_top() + egui::vec2(100.0, 52.0);
        // 先悬停一帧，让菜单项注册交互区域。
        frame(vec![Event::PointerMoved(item_pos)]);
        let (chosen, _) = frame(vec![
            Event::PointerMoved(item_pos),
            Event::PointerButton {
                pos: item_pos,
                button: PointerButton::Primary,
                pressed: true,
                modifiers: Modifiers::NONE,
            },
            Event::PointerButton {
                pos: item_pos,
                button: PointerButton::Primary,
                pressed: false,
                modifiers: Modifiers::NONE,
            },
        ]);
        assert_eq!(chosen, Some(0), "点击第一项应返回下标 0");
    }
}
