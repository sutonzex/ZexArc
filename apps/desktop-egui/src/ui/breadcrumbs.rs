//! 浏览器视图的路径面包屑。

use egui::{Layout, RichText, Sense, TextWrapMode};

use crate::theme::{palette, Palette};

/// 面包屑栏高度。
const BAR_HEIGHT: f32 = 36.0;
/// 各段文字与分隔符之间的间距。
const GAP: f32 = 2.0;

/// 面包屑栏：内容区顶部的一行，左右各留 12px。返回点击导航的目标。
pub fn show_breadcrumb_bar(
    ui: &mut egui::Ui,
    archive_name: &str,
    current_dir: &str,
) -> Option<String> {
    let mut navigate = None;
    egui::Frame::default()
        .inner_margin(egui::Margin::symmetric(12, 0))
        .show(ui, |ui| {
            ui.set_height(BAR_HEIGHT);
            ui.horizontal_centered(|ui| {
                navigate = show_breadcrumbs(ui, archive_name, current_dir);
            });
        });
    navigate
}

/// 画出可点击的路径面包屑；返回点击的目标路径（`None` 表示没有点击）。
///
/// 整行不换行：放不下时各段均摊可用宽度、尾部省略，不会画出自己的那一栏——
/// 越界的内容会把上层界面的可用宽度撑大，后面文件表的列就会错位。
pub fn show_breadcrumbs(
    ui: &mut egui::Ui,
    archive_name: &str,
    current_dir: &str,
) -> Option<String> {
    let p = palette(ui.ctx());
    let segments: Vec<&str> = current_dir
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    let mut navigate: Option<String> = None;

    // 归档名在前，后面依次是各级目录。
    let names: Vec<&str> = std::iter::once(archive_name)
        .chain(segments.iter().copied())
        .collect();
    let natural: Vec<f32> = names.iter().map(|&name| text_width(ui, name)).collect();
    // 每个分隔符连同两侧间距占的宽度；各段文字之后也各有一个间距。
    let separator = text_width(ui, "›") + GAP;
    let reserved = (separator + GAP) * segments.len() as f32 + GAP * names.len() as f32;
    let width = ui.available_width();
    let widths = crumb_widths(&natural, (width - reserved).max(0.0));

    ui.allocate_ui_with_layout(
        egui::vec2(width, BAR_HEIGHT),
        Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.spacing_mut().item_spacing.x = GAP;

            for (index, &name) in names.iter().enumerate() {
                if index > 0 {
                    ui.label(RichText::new("›").size(12.0).color(p.text2));
                }
                let current = index == names.len() - 1;
                let color = if index == 0 {
                    p.accent
                } else if current {
                    p.text
                } else {
                    p.text2
                };
                // 分到的宽度小于自然宽度，说明这一段要截断。
                let limit = (widths[index] < natural[index]).then_some(widths[index]);
                crumb(ui, p, name, limit, color, current, || {
                    navigate = Some(segments[..index].join("/"))
                });
            }
        },
    );

    navigate
}

/// 面包屑一段文字的宽度（不换行、不截断时）。
fn text_width(ui: &egui::Ui, text: &str) -> f32 {
    egui::WidgetText::from(RichText::new(text).size(12.5))
        .into_galley(
            ui,
            Some(TextWrapMode::Extend),
            f32::INFINITY,
            egui::TextStyle::Body,
        )
        .size()
        .x
}

/// 空间不够时各段均摊可用宽度：返回每段的显示宽度（不超过自然宽度）。
fn crumb_widths(natural: &[f32], avail: f32) -> Vec<f32> {
    let total: f32 = natural.iter().sum();
    if total <= avail {
        return natural.to_vec();
    }
    // 从均分起步，把短段用不完的宽度一轮轮平分给仍超限的段。
    let mut cap = avail / natural.len() as f32;
    for _ in 0..natural.len() {
        let long = natural.iter().filter(|&&width| width > cap).count();
        let used: f32 = natural.iter().map(|width| width.min(cap)).sum();
        let spare = avail - used;
        if long == 0 || spare <= 0.0 {
            break;
        }
        cap += spare / long as f32;
    }
    natural.iter().map(|width| width.min(cap)).collect()
}

/// 面包屑里的一段。`limit` 是这一段的宽度上限：放得下时为 `None`，按自然宽度画；
/// 放不下时限定宽度、尾部省略。
fn crumb(
    ui: &mut egui::Ui,
    p: Palette,
    text: &str,
    limit: Option<f32>,
    color: egui::Color32,
    current: bool,
    on_click: impl FnOnce(),
) {
    let mut rich = RichText::new(text).size(12.5).color(color);
    if current {
        rich = rich.strong();
    }
    let label = egui::Label::new(rich).sense(Sense::click());
    let response = match limit {
        Some(width) => {
            ui.allocate_ui_with_layout(
                egui::vec2(width, BAR_HEIGHT),
                Layout::left_to_right(egui::Align::Center),
                |ui| ui.add(label.truncate().show_tooltip_when_elided(false)),
            )
            .inner
        }
        None => ui.add(label),
    };
    if response.hovered() {
        ui.painter()
            .rect_filled(response.rect.expand(4.0), 5.0, p.hover);
    }
    if response.clicked() {
        on_click();
    }
    // 被截断的段悬停时给出完整名字，其余提示可以点击。
    response.on_hover_text(match limit {
        Some(_) => text,
        None => "点击切换目录",
    });
}

#[cfg(test)]
mod tests {
    use egui::{Event, Modifiers, PointerButton, Pos2, Rect};
    use zex_app::ThemeSetting;

    use super::*;
    use crate::theme::apply_theme;

    /// 主窗口默认宽度。
    const WIDTH: f32 = 1000.0;

    fn styled_ctx() -> egui::Context {
        let ctx = egui::Context::default();
        apply_theme(&ctx, ThemeSetting::Light);
        ctx
    }

    fn assert_close(actual: &[f32], expected: &[f32]) {
        assert_eq!(actual.len(), expected.len(), "段数不一致：{actual:?}");
        for (index, (value, want)) in actual.iter().zip(expected).enumerate() {
            assert!(
                (value - want).abs() < 0.01,
                "第 {index} 段宽度 {value}，应为 {want}"
            );
        }
    }

    /// 画一帧主界面内容区，面包屑栏在顶部。返回 egui 输出、导航目标，
    /// 以及面包屑画完后内容区还剩的可用宽度。
    fn draw(
        ctx: &egui::Context,
        archive_name: &str,
        current_dir: &str,
        events: Vec<Event>,
    ) -> (egui::FullOutput, Option<String>, f32) {
        let mut navigate = None;
        let mut available_after = 0.0;
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(WIDTH, 640.0))),
            events,
            ..Default::default()
        };
        let output = ctx.run_ui(input, |ui| {
            egui::CentralPanel::default()
                .frame(egui::Frame::default().inner_margin(egui::Margin::same(0)))
                .show(ui, |ui| {
                    navigate = show_breadcrumb_bar(ui, archive_name, current_dir);
                    available_after = ui.available_width();
                });
        });
        (output, navigate, available_after)
    }

    /// 画面里上沿在 `above` 之上的文字，及它们各自的右边界。
    fn texts_above(output: &egui::FullOutput, above: f32) -> Vec<(String, f32)> {
        output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.pos.y < above => Some((
                    text.galley.text().chars().take(12).collect(),
                    text.galley.rect.translate(text.pos.to_vec2()).right(),
                )),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn crumbs_keep_their_natural_width_when_they_fit() {
        assert_close(
            &crumb_widths(&[100.0, 40.0, 60.0], 500.0),
            &[100.0, 40.0, 60.0],
        );
    }

    #[test]
    fn short_crumbs_keep_their_width_and_long_ones_share_the_rest() {
        assert_close(
            &crumb_widths(&[900.0, 50.0, 100.0], 400.0),
            &[250.0, 50.0, 100.0],
        );
    }

    #[test]
    fn equally_long_crumbs_are_cut_to_equal_width() {
        assert_close(
            &crumb_widths(&[300.0, 300.0, 300.0], 450.0),
            &[150.0, 150.0, 150.0],
        );
    }

    /// 回归：归档名再长，面包屑也不能画出自己的那一栏。
    #[test]
    fn overlong_archive_name_stays_inside_the_breadcrumb_bar() {
        let ctx = styled_ctx();
        let archive_name = "很长的归档名".repeat(30);
        let (output, _, _) = draw(&ctx, &archive_name, "子目录", Vec::new());
        let overflowing: Vec<String> = texts_above(&output, BAR_HEIGHT)
            .into_iter()
            .filter(|(_, right)| *right > WIDTH)
            .map(|(text, _)| text)
            .collect();
        output.drop_without_applying_deltas();
        assert!(
            overflowing.is_empty(),
            "面包屑越出了面板右缘：{overflowing:?}"
        );
    }

    /// 回归：面包屑越界会撑大内容区的可用宽度，后面文件表的列因此被挤到面板外。
    /// 面包屑画完之后，内容区的可用宽度必须原样不变。
    #[test]
    fn breadcrumbs_leave_the_available_width_of_what_comes_after_untouched() {
        let ctx = styled_ctx();
        let archive_name = "很长的归档名".repeat(30);
        let (output, _, available_after) = draw(&ctx, &archive_name, "子目录", Vec::new());
        output.drop_without_applying_deltas();
        assert_eq!(available_after, WIDTH, "面包屑把内容区的可用宽度撑大了");
    }

    /// 保护现有行为：都放得下时任何一段都不该被截断。
    #[test]
    fn short_crumbs_are_drawn_in_full() {
        let ctx = styled_ctx();
        let (output, _, available_after) = draw(&ctx, "归档.zip", "子目录/更深的目录", Vec::new());
        let elided: Vec<String> = output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.elided => {
                    Some(text.galley.text().chars().take(12).collect())
                }
                _ => None,
            })
            .collect();
        output.drop_without_applying_deltas();
        assert!(elided.is_empty(), "放得下的段被截断了：{elided:?}");
        assert_eq!(available_after, WIDTH);
    }

    /// 保护现有行为：点哪一段就导航到哪一段（归档名回到根目录）。
    #[test]
    fn clicking_each_crumb_navigates_to_its_directory() {
        let ctx = styled_ctx();
        let archive_name = "很长的归档名".repeat(30);
        draw(&ctx, &archive_name, "子目录", Vec::new())
            .0
            .drop_without_applying_deltas();

        // 在面包屑栏中线上自右向左逐点点击，记下每一点导航到哪里。
        let mut visited = Vec::new();
        let mut x = WIDTH - 16.0;
        while x > 8.0 {
            let pos = egui::pos2(x, 18.0);
            let press = |pressed| Event::PointerButton {
                pos,
                button: PointerButton::Primary,
                pressed,
                modifiers: Modifiers::NONE,
            };
            draw(
                &ctx,
                &archive_name,
                "子目录",
                vec![Event::PointerMoved(pos), press(true)],
            )
            .0
            .drop_without_applying_deltas();
            let (output, navigate, _) = draw(&ctx, &archive_name, "子目录", vec![press(false)]);
            output.drop_without_applying_deltas();
            if let Some(target) = navigate {
                if visited.last() != Some(&target) {
                    visited.push(target);
                }
            }
            x -= 4.0;
        }
        assert_eq!(visited, vec!["子目录".to_owned(), String::new()]);
    }

    /// 保护现有行为：归档名被截断后，点击它仍然回到归档根目录。
    #[test]
    fn clicking_a_truncated_archive_crumb_still_navigates_to_the_root() {
        let ctx = styled_ctx();
        let archive_name = "很长的归档名".repeat(30);
        draw(&ctx, &archive_name, "子目录", Vec::new())
            .0
            .drop_without_applying_deltas();
        let pos = Pos2 { x: 40.0, y: 18.0 };
        let press = |pressed| Event::PointerButton {
            pos,
            button: PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        };
        draw(
            &ctx,
            &archive_name,
            "子目录",
            vec![Event::PointerMoved(pos), press(true)],
        )
        .0
        .drop_without_applying_deltas();
        let (output, navigate, _) = draw(&ctx, &archive_name, "子目录", vec![press(false)]);
        output.drop_without_applying_deltas();
        assert_eq!(navigate.as_deref(), Some(""));
    }
}
