//! The BlackWall emblem — a crimson data barrier rising on a pitch-black tile.
//!
//! Redesign (2026-12-21): the dokkaebi mascot is replaced by an original cyberpunk
//! "BlackWall" mark: a near-black chamfered tile (`#05050A`) holding a sharp, stepped wall
//! whose vertical slats are data streams, lit in neon crimson (`#FF1A2D` / `#C80D1F` /
//! `#4D040B`) with glitch slices and a hot core line.
//!
//! ## Why the geometry is plain data
//!
//! [`emblem`] returns a list of [`Prim`] shapes on a 100×100 grid instead of drawing directly
//! with an `egui` painter. The same list is painted into a window ([`paint`], Windows), written
//! as an SVG ([`svg`], any platform) and exported as JSON for the PNG preview script — so what
//! a Linux test checks, what a reviewer sees in the preview and what the Windows window paints
//! cannot drift apart. No image asset is shipped.

use std::fmt::Write as _;

/// Red/green/blue/alpha colour.
pub type Rgba = (u8, u8, u8, u8);

/// The emblem's palette (the dashboard's cyberpunk theme as plain values, so the mark can be
/// rendered without an `egui` context).
pub mod ink {
    use super::Rgba;
    /// Tile background — pitch black (`#05050A`).
    pub const TILE: Rgba = (5, 5, 10, 255);
    /// Tile border — deep crimson (`#C80D1F`).
    pub const EDGE: Rgba = (200, 13, 31, 255);
    /// Wall body fill — nearly black maroon.
    pub const WALL: Rgba = (18, 4, 10, 255);
    /// Background data streams — dark crimson (`#4D040B`).
    pub const STREAM: Rgba = (77, 4, 11, 255);
    /// Neon crimson accent (`#FF1A2D`).
    pub const NEON: Rgba = (255, 26, 45, 255);
    /// Hot core highlight.
    pub const HOT: Rgba = (255, 214, 220, 255);
}

/// One vector primitive on the 100×100 emblem grid.
#[derive(Debug, Clone, PartialEq)]
pub enum Prim {
    /// An axis-aligned rectangle with rounded corners.
    Rect {
        /// Top-left corner.
        xy: (f32, f32),
        /// Width and height.
        size: (f32, f32),
        /// Corner radius.
        radius: f32,
        /// Fill colour, when filled.
        fill: Option<Rgba>,
        /// Stroke colour and width, when outlined.
        stroke: Option<(Rgba, f32)>,
    },
    /// A polyline (a closed outline is just the first point repeated at the end).
    Line {
        /// Points in order.
        points: Vec<(f32, f32)>,
        /// Stroke width.
        width: f32,
        /// Stroke colour.
        color: Rgba,
    },
    /// A circle.
    Circle {
        /// Centre.
        center: (f32, f32),
        /// Radius.
        radius: f32,
        /// Fill colour, when filled.
        fill: Option<Rgba>,
        /// Stroke colour and width, when outlined.
        stroke: Option<(Rgba, f32)>,
    },
}

/// The stepped wall columns `(x, top, width, height)` — symmetric about x = 50, peaking in a
/// tall centre spire at y = 12.
const WALL_COLUMNS: [(f32, f32, f32, f32); 9] = [
    (16.0, 64.0, 8.0, 22.0),
    (24.0, 52.0, 8.0, 34.0),
    (32.0, 40.0, 8.0, 46.0),
    (40.0, 26.0, 8.0, 60.0),
    (48.0, 12.0, 4.0, 74.0),
    (52.0, 26.0, 8.0, 60.0),
    (60.0, 40.0, 8.0, 46.0),
    (68.0, 52.0, 8.0, 34.0),
    (76.0, 64.0, 8.0, 22.0),
];

/// The emblem as vector primitives, painted back to front.
pub fn emblem() -> Vec<Prim> {
    let mut out = Vec::new();

    // 1. The black tile.
    out.push(Prim::Rect {
        xy: (6.0, 6.0),
        size: (88.0, 88.0),
        radius: 14.0,
        fill: Some(ink::TILE),
        stroke: Some((ink::EDGE, 2.4)),
    });

    // 2. Faint vertical data streams behind the wall (the reference image's rising lines).
    for (x, top, alpha) in [
        (18.0_f32, 34.0_f32, 150_u8),
        (26.0, 22.0, 110),
        (34.0, 28.0, 130),
        (42.0, 18.0, 120),
        (58.0, 18.0, 120),
        (66.0, 28.0, 130),
        (74.0, 22.0, 110),
        (82.0, 34.0, 150),
    ] {
        out.push(Prim::Line {
            points: vec![(x, top), (x, 86.0)],
            width: 1.2,
            color: (ink::STREAM.0, ink::STREAM.1, ink::STREAM.2, alpha),
        });
    }

    // 3. The wall body: nine sharp columns, tallest in the centre.
    for (x, top, width, height) in WALL_COLUMNS {
        out.push(Prim::Rect {
            xy: (x, top),
            size: (width, height),
            radius: 0.0,
            fill: Some(ink::WALL),
            stroke: None,
        });
    }

    // 4. Vertical slats inside the wall — the data streams the wall is made of.
    for (x, top) in [
        (20.0_f32, 68.0_f32),
        (25.0, 58.0),
        (29.0, 56.0),
        (35.0, 44.0),
        (39.0, 42.0),
        (45.0, 30.0),
        (55.0, 30.0),
        (61.0, 42.0),
        (65.0, 44.0),
        (71.0, 56.0),
        (75.0, 58.0),
        (80.0, 68.0),
    ] {
        let (color, width) = if (x - 50.0).abs() <= 6.0 {
            (ink::NEON, 2.4)
        } else if (x - 50.0).abs() <= 16.0 {
            ((255, 60, 78, 255), 2.0)
        } else {
            ((160, 12, 26, 255), 1.6)
        };
        out.push(Prim::Line {
            points: vec![(x, top), (x, 84.0)],
            width,
            color,
        });
    }

    // 5. The neon outline of the stepped wall.
    out.push(Prim::Line {
        points: vec![
            (16.0, 86.0),
            (16.0, 64.0),
            (24.0, 64.0),
            (24.0, 52.0),
            (32.0, 52.0),
            (32.0, 40.0),
            (40.0, 40.0),
            (40.0, 26.0),
            (48.0, 26.0),
            (48.0, 12.0),
            (52.0, 12.0),
            (52.0, 26.0),
            (60.0, 26.0),
            (60.0, 40.0),
            (68.0, 40.0),
            (68.0, 52.0),
            (76.0, 52.0),
            (76.0, 64.0),
            (84.0, 64.0),
            (84.0, 86.0),
        ],
        width: 2.4,
        color: ink::NEON,
    });

    // 6. Glitch slices cutting across the barrier.
    for (xy, size, color) in [
        (
            (26.0_f32, 55.0_f32),
            (22.0_f32, 2.2_f32),
            (255, 70, 86, 255),
        ),
        ((53.0, 43.0), (21.0, 2.2), (255, 130, 140, 255)),
        ((38.0, 69.0), (24.0, 2.0), (200, 13, 31, 255)),
    ] {
        out.push(Prim::Rect {
            xy,
            size,
            radius: 0.0,
            fill: Some(color),
            stroke: None,
        });
    }

    // 7. The hot core line with its glow, and a spark above the spire.
    out.push(Prim::Line {
        points: vec![(50.0, 14.0), (50.0, 84.0)],
        width: 6.0,
        color: (255, 26, 45, 70),
    });
    out.push(Prim::Circle {
        center: (50.0, 9.0),
        radius: 1.5,
        fill: Some(ink::HOT),
        stroke: None,
    });
    out.push(Prim::Line {
        points: vec![(50.0, 12.0), (50.0, 84.0)],
        width: 1.8,
        color: ink::HOT,
    });

    // 8. The base line and its reflection rising off the floor.
    out.push(Prim::Line {
        points: vec![(16.0, 86.0), (84.0, 86.0)],
        width: 2.8,
        color: ink::NEON,
    });
    for x in [30.0_f32, 38.0, 46.0, 54.0, 62.0, 70.0] {
        out.push(Prim::Line {
            points: vec![(x, 88.0), (x, 93.0)],
            width: 1.4,
            color: (200, 13, 31, 180),
        });
    }

    out
}

/// `#rrggbb` for a colour.
#[cfg_attr(not(test), allow(dead_code))]
fn hex(color: Rgba) -> String {
    format!("#{:02X}{:02X}{:02X}", color.0, color.1, color.2)
}

/// The emblem as a standalone SVG document (100×100 viewBox) — the preview artifact and the
/// format anyone can open without Windows.
#[cfg_attr(not(test), allow(dead_code))]
pub fn svg() -> String {
    let mut out = String::new();
    out.push_str(
        r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100" width="100" height="100">"#,
    );
    out.push('\n');
    for prim in emblem() {
        match prim {
            Prim::Rect {
                xy,
                size,
                radius,
                fill,
                stroke,
            } => {
                let mut attrs = format!(
                    "x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"{}\"",
                    xy.0, xy.1, size.0, size.1, radius
                );
                if let Some(fill) = fill {
                    let _ = write!(
                        attrs,
                        " fill=\"{}\" fill-opacity=\"{:.3}\"",
                        hex(fill),
                        f32::from(fill.3) / 255.0
                    );
                } else {
                    attrs.push_str(" fill=\"none\"");
                }
                if let Some((color, width)) = stroke {
                    let _ = write!(
                        attrs,
                        " stroke=\"{}\" stroke-opacity=\"{:.3}\" stroke-width=\"{width}\"",
                        hex(color),
                        f32::from(color.3) / 255.0
                    );
                }
                let _ = writeln!(out, "  <rect {attrs}/>");
            }
            Prim::Line {
                points,
                width,
                color,
            } => {
                let list: Vec<String> = points.iter().map(|(x, y)| format!("{x},{y}")).collect();
                let _ = writeln!(
                    out,
                    "  <polyline points=\"{}\" fill=\"none\" stroke=\"{}\" stroke-opacity=\"{:.3}\" stroke-width=\"{width}\" stroke-linecap=\"square\" stroke-linejoin=\"miter\"/>",
                    list.join(" "),
                    hex(color),
                    f32::from(color.3) / 255.0
                );
            }
            Prim::Circle {
                center,
                radius,
                fill,
                stroke,
            } => {
                let mut attrs = format!("cx=\"{}\" cy=\"{}\" r=\"{radius}\"", center.0, center.1);
                if let Some(fill) = fill {
                    let _ = write!(
                        attrs,
                        " fill=\"{}\" fill-opacity=\"{:.3}\"",
                        hex(fill),
                        f32::from(fill.3) / 255.0
                    );
                } else {
                    attrs.push_str(" fill=\"none\"");
                }
                if let Some((color, width)) = stroke {
                    let _ = write!(
                        attrs,
                        " stroke=\"{}\" stroke-opacity=\"{:.3}\" stroke-width=\"{width}\"",
                        hex(color),
                        f32::from(color.3) / 255.0
                    );
                }
                let _ = writeln!(out, "  <circle {attrs}/>");
            }
        }
    }
    out.push_str("</svg>\n");
    out
}

/// The emblem as JSON primitives for `scripts/preview-logo.py`:
/// `{"prims":[{"kind":"rect","x":..,"y":..,"w":..,"h":..,"r":..,"fill":[r,g,b,a],"stroke":[r,g,b,a,w]},...]}`.
#[cfg_attr(not(test), allow(dead_code))]
pub fn emblem_json() -> String {
    let mut prims = Vec::new();
    for prim in emblem() {
        let value = match prim {
            Prim::Rect {
                xy,
                size,
                radius,
                fill,
                stroke,
            } => serde_json::json!({
                "kind": "rect", "x": xy.0, "y": xy.1, "w": size.0, "h": size.1, "r": radius,
                "fill": fill.map(|c| (c.0, c.1, c.2, c.3)),
                "stroke": stroke.map(|(c, w)| (c.0, c.1, c.2, c.3, w)),
            }),
            Prim::Line {
                points,
                width,
                color,
            } => serde_json::json!({
                "kind": "line",
                "points": points.iter().map(|(x, y)| vec![*x, *y]).collect::<Vec<_>>(),
                "width": width,
                "color": (color.0, color.1, color.2, color.3),
            }),
            Prim::Circle {
                center,
                radius,
                fill,
                stroke,
            } => serde_json::json!({
                "kind": "circle", "x": center.0, "y": center.1, "r": radius,
                "fill": fill.map(|c| (c.0, c.1, c.2, c.3)),
                "stroke": stroke.map(|(c, w)| (c.0, c.1, c.2, c.3, w)),
            }),
        };
        prims.push(value);
    }
    serde_json::json!({ "prims": prims }).to_string()
}

// ---------------------------------------------------------------------------------------
// egui painting (Windows)
// ---------------------------------------------------------------------------------------

/// Allocates a `size`-point square and paints the emblem in it.
#[cfg(windows)]
pub fn draw(ui: &mut eframe::egui::Ui, size: f32) -> eframe::egui::Response {
    use eframe::egui::{vec2, Sense};

    let (rect, response) = ui.allocate_exact_size(vec2(size, size), Sense::hover());
    paint(ui.painter(), rect);
    response
}

/// Paints the emblem into `rect` (designed on a 100×100 grid).
#[cfg(windows)]
pub fn paint(painter: &eframe::egui::Painter, rect: eframe::egui::Rect) {
    use eframe::egui::{pos2, vec2, Color32, Rect, Rounding, Shape, Stroke};

    let s = rect.width() / 100.0;
    let at =
        |x: f32, y: f32| -> eframe::egui::Pos2 { pos2(rect.left() + x * s, rect.top() + y * s) };
    let rgba = |c: Rgba| Color32::from_rgba_unmultiplied(c.0, c.1, c.2, c.3);

    for prim in emblem() {
        match prim {
            Prim::Rect {
                xy,
                size,
                radius,
                fill,
                stroke,
            } => {
                let target = Rect::from_min_size(at(xy.0, xy.1), vec2(size.0 * s, size.1 * s));
                let rounding = Rounding::same(radius * s);
                if let Some(fill) = fill {
                    painter.rect_filled(target, rounding, rgba(fill));
                }
                if let Some((color, width)) = stroke {
                    painter.rect_stroke(target, rounding, Stroke::new(width * s, rgba(color)));
                }
            }
            Prim::Line {
                points,
                width,
                color,
            } => {
                let points: Vec<eframe::egui::Pos2> =
                    points.into_iter().map(|(x, y)| at(x, y)).collect();
                painter.add(Shape::line(points, Stroke::new(width * s, rgba(color))));
            }
            Prim::Circle {
                center,
                radius,
                fill,
                stroke,
            } => {
                let center = at(center.0, center.1);
                if let Some(fill) = fill {
                    painter.circle_filled(center, radius * s, rgba(fill));
                }
                if let Some((color, width)) = stroke {
                    painter.circle_stroke(center, radius * s, Stroke::new(width * s, rgba(color)));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_emblem_is_a_black_tile_with_a_crimson_vertical_barrier() {
        let prims = emblem();
        // The first shape is the pitch-black tile with the deep crimson border.
        match &prims[0] {
            Prim::Rect { fill, stroke, .. } => {
                assert_eq!(*fill, Some((5, 5, 10, 255)));
                assert_eq!(stroke.map(|(c, _)| c), Some((200, 13, 31, 255)));
            }
            other => panic!("first primitive is the tile, got {other:?}"),
        }
        // Neon crimson and its deep shades are all present.
        let uses = |needle: Rgba| {
            prims.iter().any(|prim| match prim {
                Prim::Rect { fill, stroke, .. } => {
                    *fill == Some(needle) || stroke.is_some_and(|(c, _)| c == needle)
                }
                Prim::Line { color, .. } => *color == needle,
                Prim::Circle { fill, stroke, .. } => {
                    *fill == Some(needle) || stroke.is_some_and(|(c, _)| c == needle)
                }
            })
        };
        assert!(uses(ink::NEON), "neon crimson outline");
        assert!(uses(ink::EDGE), "deep crimson");
        assert!(uses(ink::HOT), "hot core");
        // There is a vertical line for the core and nine stepped columns for the wall.
        let vertical_lines = prims
            .iter()
            .filter(|prim| match prim {
                Prim::Line { points, .. } => {
                    points.len() == 2 && (points[0].0 - points[1].0).abs() < 0.01 && {
                        let (a, b) = (points[0].1, points[1].1);
                        (a - b).abs() > 5.0
                    }
                }
                _ => false,
            })
            .count();
        assert!(
            vertical_lines >= 15,
            "vertical data streams: {vertical_lines}"
        );
        let wall_columns = prims
            .iter()
            .filter(|prim| {
                matches!(
                    prim,
                    Prim::Rect { fill, stroke: None, .. } if *fill == Some(ink::WALL)
                )
            })
            .count();
        assert_eq!(wall_columns, WALL_COLUMNS.len());
        // The centre column is the tallest and the square is symmetric about x = 50.
        let centre = WALL_COLUMNS[4];
        assert_eq!(centre.0 + centre.2 / 2.0, 50.0);
        assert!(WALL_COLUMNS.iter().all(|column| column.1 >= centre.1));
        for left in &WALL_COLUMNS[..4] {
            let mirror = 100.0 - (left.0 + left.2);
            assert!(
                WALL_COLUMNS
                    .iter()
                    .any(|right| (right.0 - mirror).abs() < 0.01 && right.1 == left.1),
                "no mirror for {left:?}"
            );
        }
    }

    #[test]
    fn every_primitive_stays_inside_the_100_grid() {
        for prim in emblem() {
            match prim {
                Prim::Rect { xy, size, .. } => {
                    assert!(xy.0 >= 0.0 && xy.1 >= 0.0, "{xy:?}");
                    assert!(
                        xy.0 + size.0 <= 100.0 && xy.1 + size.1 <= 100.0,
                        "{xy:?} {size:?}"
                    );
                }
                Prim::Line { points, .. } => {
                    for (x, y) in points {
                        assert!(
                            (0.0..=100.0).contains(&x) && (0.0..=100.0).contains(&y),
                            "{x},{y}"
                        );
                    }
                }
                Prim::Circle { center, radius, .. } => {
                    assert!((0.0..=100.0).contains(&center.0) && (0.0..=100.0).contains(&center.1));
                    assert!(radius > 0.0 && radius < 50.0);
                }
            }
        }
    }

    #[test]
    fn the_svg_and_json_exports_carry_the_same_emblem() {
        let svg = svg();
        assert!(svg.starts_with("<svg "), "{svg}");
        assert!(svg.ends_with("</svg>\n"));
        assert!(svg.contains("#05050A"), "tile colour in svg");
        assert!(svg.contains("#FF1A2D"), "neon crimson in svg");
        assert!(svg.contains("#C80D1F"), "deep crimson in svg");
        assert_eq!(
            svg.matches("<polyline ").count() + svg.matches("<rect ").count(),
            {
                emblem()
                    .iter()
                    .filter(|prim| !matches!(prim, Prim::Circle { .. }))
                    .count()
            }
        );
        let json: serde_json::Value =
            serde_json::from_str(&emblem_json()).expect("emblem json parses");
        assert_eq!(json["prims"].as_array().map(Vec::len), Some(emblem().len()));
    }

    /// Writes the emblem SVG into `docs/reports/screenshots` and a JSON dump (emblem primitives
    /// + the three tray icons) that `scripts/preview-logo.py` turns into PNGs.
    ///
    /// Ignored by default: it writes files, which an ordinary `cargo test` must not do.
    /// Run: `cargo test -p blackwall-tray preview_artifacts -- --ignored --nocapture`, then
    /// `python3 scripts/preview-logo.py`.
    #[test]
    #[ignore = "preview generator: writes the logo SVG and a JSON dump for scripts/preview-logo.py"]
    fn preview_artifacts() {
        use crate::model::{render_icon_rgba, ShieldColor, ICON_SIZE};

        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let dir = root.join("docs/reports/screenshots");
        std::fs::create_dir_all(&dir).expect("screenshots dir");
        std::fs::write(dir.join("20261221_blackwall_logo.svg"), svg()).expect("svg");

        let mut icons = serde_json::Map::new();
        for color in [ShieldColor::Green, ShieldColor::Amber, ShieldColor::Red] {
            let rgba = render_icon_rgba(color);
            let pixels: Vec<serde_json::Value> = rgba
                .chunks(4)
                .map(|pixel| serde_json::json!([pixel[0], pixel[1], pixel[2], pixel[3]]))
                .collect();
            icons.insert(
                color.name().to_string(),
                serde_json::json!({ "size": ICON_SIZE, "pixels": pixels }),
            );
        }
        let dump = serde_json::json!({
            "logo": serde_json::from_str::<serde_json::Value>(&emblem_json())
                .expect("emblem json"),
            "icons": icons,
        });
        let path = std::env::temp_dir().join("bw_logo_preview.json");
        std::fs::write(
            &path,
            serde_json::to_string(&dump).expect("serialize preview dump"),
        )
        .expect("write preview dump");
        println!("logo preview json: {}", path.display());
    }
}
