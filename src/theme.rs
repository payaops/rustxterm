//! OLED-black (Zed One Dark inspired) skin for egui plus terminal color schemes.

use egui::{Color32, CornerRadius, FontFamily, FontId, Stroke, TextStyle, Visuals};
use serde::{Deserialize, Serialize};

// OLED black skin, palette after Zed's One Dark (text #dce0e5, accent #74ade8).
pub const BG: Color32 = Color32::from_rgb(0x00, 0x00, 0x00);
pub const PANEL: Color32 = Color32::from_rgb(0x0a, 0x0a, 0x0b);
pub const PANEL_LIGHT: Color32 = Color32::from_rgb(0x17, 0x18, 0x1b);
pub const BORDER: Color32 = Color32::from_rgb(0x26, 0x28, 0x2d);
pub const ACCENT: Color32 = Color32::from_rgb(0x74, 0xad, 0xe8);
pub const ACCENT_DIM: Color32 = Color32::from_rgb(0x1d, 0x35, 0x52);
pub const TEXT: Color32 = Color32::from_rgb(0xdc, 0xe0, 0xe5);
pub const TEXT_DIM: Color32 = Color32::from_rgb(0x87, 0x8a, 0x98);
pub const GREEN: Color32 = Color32::from_rgb(0xa1, 0xc1, 0x81);
pub const ORANGE: Color32 = Color32::from_rgb(0xde, 0xc1, 0x84);
pub const RED: Color32 = Color32::from_rgb(0xd0, 0x72, 0x77);
pub const HOVER: Color32 = Color32::from_rgb(0x1e, 0x20, 0x24);
pub const SELECTION: Color32 = Color32::from_rgb(0x2a, 0x3f, 0x5a);

pub fn apply(ctx: &egui::Context) {
    let mut v = Visuals::dark();
    v.override_text_color = Some(TEXT);
    v.panel_fill = PANEL;
    v.window_fill = PANEL;
    v.extreme_bg_color = BG;
    v.faint_bg_color = PANEL_LIGHT;
    v.code_bg_color = BG;
    v.hyperlink_color = ACCENT;
    v.selection.bg_fill = ACCENT_DIM;
    v.selection.stroke = Stroke::new(1.0_f32, ACCENT);
    v.window_stroke = Stroke::new(1.0_f32, BORDER);
    v.window_corner_radius = CornerRadius::same(6);
    v.menu_corner_radius = CornerRadius::same(4);

    let r = CornerRadius::same(3);
    v.widgets.noninteractive.bg_fill = PANEL;
    v.widgets.noninteractive.weak_bg_fill = PANEL;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT);
    v.widgets.inactive.bg_fill = PANEL_LIGHT;
    v.widgets.inactive.weak_bg_fill = PANEL_LIGHT;
    v.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT);
    v.widgets.inactive.corner_radius = r;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    v.text_edit_bg_color = Some(BG);
    v.widgets.hovered.bg_fill = HOVER;
    v.widgets.hovered.weak_bg_fill = HOVER;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, ACCENT);
    v.widgets.hovered.corner_radius = r;
    v.widgets.active.bg_fill = ACCENT_DIM;
    v.widgets.active.weak_bg_fill = ACCENT_DIM;
    v.widgets.active.bg_stroke = Stroke::new(1.0_f32, ACCENT);
    v.widgets.active.corner_radius = r;
    v.widgets.open.bg_fill = ACCENT_DIM;
    v.widgets.open.weak_bg_fill = ACCENT_DIM;
    ctx.set_visuals(v);

    ctx.style_mut(|s| {
        s.spacing.item_spacing = egui::vec2(6.0, 4.0);
        s.spacing.button_padding = egui::vec2(6.0, 3.0);
        s.text_styles.insert(TextStyle::Body, FontId::new(13.0, FontFamily::Proportional));
        s.text_styles.insert(TextStyle::Button, FontId::new(13.0, FontFamily::Proportional));
        s.text_styles.insert(TextStyle::Small, FontId::new(11.0, FontFamily::Proportional));
        s.text_styles.insert(TextStyle::Heading, FontId::new(18.0, FontFamily::Proportional));
    });
}

/// Terminal palette: 16 ANSI colors + fg/bg/cursor.
#[derive(Clone, Debug)]
pub struct Palette {
    pub name: &'static str,
    pub fg: Color32,
    pub bg: Color32,
    pub cursor: Color32,
    pub ansi: [Color32; 16],
    /// Text color under a block cursor (default: background).
    pub cursor_text: Option<Color32>,
    pub selection_fg: Option<Color32>,
    pub selection_bg: Option<Color32>,
    /// Terminal background opacity (Alacritty `window.opacity`).
    pub opacity: f32,
}

impl Palette {
    /// Overlay the colors (and opacity) from the user's Alacritty config.
    pub fn with_alacritty(mut self, a: &crate::alacritty::AlacrittyConfig) -> Self {
        let c = &a.colors;
        self.name = "Alacritty config";
        self.fg = c.foreground.unwrap_or(self.fg);
        self.bg = c.background.unwrap_or(self.bg);
        self.cursor = c.cursor.or(c.foreground).unwrap_or(self.cursor);
        self.cursor_text = c.cursor_text.or(self.cursor_text);
        self.selection_fg = c.selection_fg.or(self.selection_fg);
        self.selection_bg = c.selection_bg.or(self.selection_bg);
        for i in 0..8 {
            self.ansi[i] = c.normal[i].unwrap_or(self.ansi[i]);
            self.ansi[i + 8] = c.bright[i].unwrap_or(self.ansi[i + 8]);
        }
        self.opacity = a.opacity.unwrap_or(1.0);
        self
    }
}

const fn c(hex: u32) -> Color32 {
    Color32::from_rgb((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Scheme {
    #[default]
    ZedOled,
    MobaDark,
    Monokai,
    Dracula,
    SolarizedDark,
    Nord,
    GruvboxDark,
}

impl Scheme {
    pub const ALL: [Scheme; 7] = [
        Scheme::ZedOled,
        Scheme::MobaDark,
        Scheme::Monokai,
        Scheme::Dracula,
        Scheme::SolarizedDark,
        Scheme::Nord,
        Scheme::GruvboxDark,
    ];

    pub fn palette(self) -> Palette {
        match self {
            Scheme::ZedOled => Palette {
                name: "Zed One Dark (OLED black)",
                fg: c(0xdce0e5),
                bg: c(0x000000),
                cursor: c(0x74ade8),
                ansi: [
                    c(0x282c34), c(0xe06c75), c(0x98c379), c(0xe5c07b),
                    c(0x61afef), c(0xc678dd), c(0x56b6c2), c(0xdcdfe4),
                    c(0x5c6370), c(0xea858b), c(0xaad581), c(0xffd885),
                    c(0x85c1ff), c(0xd398eb), c(0x6ed5de), c(0xfafafa),
                ],
                cursor_text: None,
                selection_fg: None,
                selection_bg: None,
                opacity: 1.0,
            },
            Scheme::MobaDark => Palette {
                name: "MobaXterm dark",
                fg: c(0xececec),
                bg: c(0x14171a),
                cursor: c(0x3d9be9),
                ansi: [
                    c(0x000000), c(0xe0574f), c(0x5cc26e), c(0xe5c07b),
                    c(0x4a9eff), c(0xc678dd), c(0x56b6c2), c(0xd0d0d0),
                    c(0x5c6370), c(0xff6e67), c(0x8ae38f), c(0xffe089),
                    c(0x6cb6ff), c(0xe39ef5), c(0x7fe0ea), c(0xffffff),
                ],
                cursor_text: None,
                selection_fg: None,
                selection_bg: None,
                opacity: 1.0,
            },
            Scheme::Monokai => Palette {
                name: "Monokai",
                fg: c(0xf8f8f2),
                bg: c(0x272822),
                cursor: c(0xf8f8f0),
                ansi: [
                    c(0x272822), c(0xf92672), c(0xa6e22e), c(0xf4bf75),
                    c(0x66d9ef), c(0xae81ff), c(0xa1efe4), c(0xf8f8f2),
                    c(0x75715e), c(0xf92672), c(0xa6e22e), c(0xf4bf75),
                    c(0x66d9ef), c(0xae81ff), c(0xa1efe4), c(0xf9f8f5),
                ],
                cursor_text: None,
                selection_fg: None,
                selection_bg: None,
                opacity: 1.0,
            },
            Scheme::Dracula => Palette {
                name: "Dracula",
                fg: c(0xf8f8f2),
                bg: c(0x282a36),
                cursor: c(0xf8f8f2),
                ansi: [
                    c(0x21222c), c(0xff5555), c(0x50fa7b), c(0xf1fa8c),
                    c(0xbd93f9), c(0xff79c6), c(0x8be9fd), c(0xf8f8f2),
                    c(0x6272a4), c(0xff6e6e), c(0x69ff94), c(0xffffa5),
                    c(0xd6acff), c(0xff92df), c(0xa4ffff), c(0xffffff),
                ],
                cursor_text: None,
                selection_fg: None,
                selection_bg: None,
                opacity: 1.0,
            },
            Scheme::SolarizedDark => Palette {
                name: "Solarized dark",
                fg: c(0x839496),
                bg: c(0x002b36),
                cursor: c(0x93a1a1),
                ansi: [
                    c(0x073642), c(0xdc322f), c(0x859900), c(0xb58900),
                    c(0x268bd2), c(0xd33682), c(0x2aa198), c(0xeee8d5),
                    c(0x002b36), c(0xcb4b16), c(0x586e75), c(0x657b83),
                    c(0x839496), c(0x6c71c4), c(0x93a1a1), c(0xfdf6e3),
                ],
                cursor_text: None,
                selection_fg: None,
                selection_bg: None,
                opacity: 1.0,
            },
            Scheme::Nord => Palette {
                name: "Nord",
                fg: c(0xd8dee9),
                bg: c(0x2e3440),
                cursor: c(0xd8dee9),
                ansi: [
                    c(0x3b4252), c(0xbf616a), c(0xa3be8c), c(0xebcb8b),
                    c(0x81a1c1), c(0xb48ead), c(0x88c0d0), c(0xe5e9f0),
                    c(0x4c566a), c(0xbf616a), c(0xa3be8c), c(0xebcb8b),
                    c(0x81a1c1), c(0xb48ead), c(0x8fbcbb), c(0xeceff4),
                ],
                cursor_text: None,
                selection_fg: None,
                selection_bg: None,
                opacity: 1.0,
            },
            Scheme::GruvboxDark => Palette {
                name: "Gruvbox dark",
                fg: c(0xebdbb2),
                bg: c(0x282828),
                cursor: c(0xebdbb2),
                ansi: [
                    c(0x282828), c(0xcc241d), c(0x98971a), c(0xd79921),
                    c(0x458588), c(0xb16286), c(0x689d6a), c(0xa89984),
                    c(0x928374), c(0xfb4934), c(0xb8bb26), c(0xfabd2f),
                    c(0x83a598), c(0xd3869b), c(0x8ec07c), c(0xebdbb2),
                ],
                cursor_text: None,
                selection_fg: None,
                selection_bg: None,
                opacity: 1.0,
            },
        }
    }
}
