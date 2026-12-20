//! The BlackWall dokkaebi — an original mascot painted with vector shapes (no image asset):
//! a white head with two horns, amber forehead stripes, round glasses and unimpressed eyes.

use eframe::egui::{self, pos2, vec2, Color32, Pos2, Rect, Sense, Shape, Stroke};

use super::{rgb, theme};

/// Allocates a `size`-point square and paints the mascot in it.
pub fn draw(ui: &mut egui::Ui, size: f32) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(vec2(size, size), Sense::hover());
    paint(ui.painter(), rect);
    response
}

/// Paints the mascot into `rect` (designed on a 100×100 grid).
pub fn paint(painter: &egui::Painter, rect: Rect) {
    let s = rect.width() / 100.0;
    let at = |x: f32, y: f32| -> Pos2 { pos2(rect.left() + x * s, rect.top() + y * s) };
    let ink = Color32::from_rgb(14, 14, 16);
    let white = Color32::from_rgb(246, 246, 244);
    let amber = rgb(theme::ACCENT);
    let outline = Stroke::new(3.2 * s, ink);

    // Horns: curved white wedges behind the head.
    for flip in [-1.0_f32, 1.0] {
        let x = |dx: f32| 50.0 + flip * dx;
        let horn = vec![
            at(x(26.0), 34.0),
            at(x(38.0), 22.0),
            at(x(47.0), 26.0),
            at(x(45.0), 40.0),
            at(x(36.0), 44.0),
        ];
        painter.add(Shape::convex_polygon(horn, white, outline));
        painter.line_segment(
            [at(x(36.0), 28.0), at(x(41.0), 37.0)],
            Stroke::new(2.0 * s, ink),
        );
    }

    // Head.
    let centre = at(50.0, 56.0);
    painter.circle(centre, 33.0 * s, white, outline);

    // Amber "claw" stripes on the forehead.
    for (top, bottom) in [
        ((40.0, 25.0), (34.0, 40.0)),
        ((52.0, 24.0), (44.0, 40.0)),
        ((63.0, 27.0), (55.0, 40.0)),
    ] {
        painter.line_segment(
            [at(top.0, top.1), at(bottom.0, bottom.1)],
            Stroke::new(4.2 * s, amber),
        );
    }

    // Eyes: amber shadow, half-closed lid, round glasses and the bridge.
    for cx in [36.0_f32, 64.0] {
        painter.circle_filled(at(cx, 59.0), 11.0 * s, amber.gamma_multiply(0.9));
        painter.circle_filled(at(cx, 61.0), 7.5 * s, white);
        painter.circle_filled(at(cx, 62.5), 2.6 * s, ink);
        painter.line_segment(
            [at(cx - 8.0, 57.5), at(cx + 8.0, 57.5)],
            Stroke::new(3.0 * s, ink),
        );
        painter.circle_stroke(at(cx, 60.0), 12.5 * s, Stroke::new(2.6 * s, ink));
    }
    painter.line_segment([at(48.5, 59.0), at(51.5, 59.0)], Stroke::new(2.6 * s, ink));

    // Whiskers.
    for (y, dy) in [(66.0, -2.0), (71.0, 1.0)] {
        painter.line_segment([at(9.0, y + dy), at(19.0, y)], Stroke::new(1.8 * s, ink));
        painter.line_segment([at(81.0, y), at(91.0, y + dy)], Stroke::new(1.8 * s, ink));
    }

    // The unimpressed mouth: a small "^".
    painter.add(Shape::line(
        vec![at(45.0, 77.0), at(50.0, 73.5), at(55.0, 77.0)],
        Stroke::new(2.4 * s, ink),
    ));
}
