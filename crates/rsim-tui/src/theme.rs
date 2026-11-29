//! The colour tokens of `ui/src/theme.ts` with the schemes `light`, `dark`,
//! `darcula` and `mono`, drawn as 24-bit colours or as the nearest colours
//! of the 256-colour palette.

use ratatui::style::Color;

/// A colour scheme.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    Light,
    Dark,
    Darcula,
    Mono,
}

impl Scheme {
    pub const ALL: [Scheme; 4] = [Scheme::Light, Scheme::Dark, Scheme::Darcula, Scheme::Mono];

    pub fn name(self) -> &'static str {
        match self {
            Scheme::Light => "light",
            Scheme::Dark => "dark",
            Scheme::Darcula => "darcula",
            Scheme::Mono => "mono",
        }
    }

    pub fn parse(name: &str) -> Option<Scheme> {
        Scheme::ALL.into_iter().find(|s| s.name() == name)
    }
}

/// The colour depth of the terminal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Depth {
    /// 24-bit colours
    True,
    /// The 256-colour palette
    Indexed,
}

impl Depth {
    /// The depth of a value of `COLORTERM`.
    pub fn of_colorterm(value: Option<&str>) -> Depth {
        match value {
            Some("truecolor" | "24bit") => Depth::True,
            _ => Depth::Indexed,
        }
    }
}

/// The colour tokens of one scheme as `0xRRGGBB`, in the order of
/// `TOKENS`.
pub type Tokens = [u32; 16];

/// The names of the tokens in `ui/src/theme.ts`.
pub const TOKENS: [&str; 16] = [
    "ground",
    "surface",
    "raise",
    "selected",
    "rule",
    "control",
    "ink",
    "ink-muted",
    "forward",
    "reply",
    "parameter",
    "deliver",
    "drop",
    "action",
    "on-action",
    "action-ink",
];

/// The tokens of a scheme.
pub fn tokens(s: Scheme) -> Tokens {
    match s {
        Scheme::Light => [
            0xF4F5F8, 0xFFFFFF, 0xF8F9FB, 0xEEF3FF, 0xE3E6EB, 0x858E9C, 0x15191F, 0x5B6472,
            0x006C78, 0x6B3FB0, 0x7A5A00, 0x2F6B00, 0xB3261E, 0x2F5BEA, 0xFFFFFF, 0x2A52D6,
        ],
        Scheme::Dark => [
            0x0F1318, 0x161B22, 0x1D242D, 0x1E2B4A, 0x2A323D, 0x6E7987, 0xE8ECF0, 0x9AA4B0,
            0x5FD0D8, 0xC9A0F5, 0xF0CE4E, 0xB9E36A, 0xFF8D75, 0x3565E0, 0xFFFFFF, 0x8FB4FF,
        ],
        Scheme::Darcula => [
            0x2B2B2B, 0x313335, 0x3C3F41, 0x27374F, 0x515557, 0x8B9095, 0xD5D8DD, 0xA9ADB2,
            0x8AC0E8, 0xC7ACE2, 0xFFC66D, 0xA9C766, 0xFF9C97, 0x365880, 0xFFFFFF, 0x92BFEC,
        ],
        Scheme::Mono => [
            0xF5F5F5, 0xFFFFFF, 0xFAFAFA, 0xE6E6E6, 0xDDDDDD, 0x878787, 0x111111, 0x595959,
            0x111111, 0x606060, 0x111111, 0x111111, 0x111111, 0x111111, 0xFFFFFF, 0x111111,
        ],
    }
}

/// The colours of the screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Theme {
    pub scheme: Scheme,
    pub depth: Depth,
    pub ground: Color,
    pub surface: Color,
    pub raise: Color,
    pub selected: Color,
    pub rule: Color,
    pub control: Color,
    pub ink: Color,
    pub ink_muted: Color,
    pub forward: Color,
    pub reply: Color,
    pub parameter: Color,
    pub deliver: Color,
    pub drop: Color,
    pub action: Color,
    pub on_action: Color,
    pub action_ink: Color,
}

impl Theme {
    pub fn new(scheme: Scheme, depth: Depth) -> Theme {
        let t = tokens(scheme);
        let c = |i: usize| colour(t[i], depth);
        Theme {
            scheme,
            depth,
            ground: c(0),
            surface: c(1),
            raise: c(2),
            selected: c(3),
            rule: c(4),
            control: c(5),
            ink: c(6),
            ink_muted: c(7),
            forward: c(8),
            reply: c(9),
            parameter: c(10),
            deliver: c(11),
            drop: c(12),
            action: c(13),
            on_action: c(14),
            action_ink: c(15),
        }
    }
}

/// The levels of each channel of the colour cube of the 256-colour palette.
const CUBE: [u8; 6] = [0, 95, 135, 175, 215, 255];

/// A colour `0xRRGGBB` at a depth.
pub fn colour(rgb: u32, depth: Depth) -> Color {
    let (r, g, b) = ((rgb >> 16) as u8, (rgb >> 8) as u8, rgb as u8);
    match depth {
        Depth::True => Color::Rgb(r, g, b),
        Depth::Indexed => Color::Indexed(nearest(r, g, b)),
    }
}

/// The index of the colour of the cube (16 to 231) or of the grey ramp (232
/// to 255) nearest to a colour, by the squared distance. A tie keeps the
/// lower index.
pub fn nearest(r: u8, g: u8, b: u8) -> u8 {
    let dist = |(x, y, z): (u8, u8, u8)| {
        let d = |p: u8, q: u8| (i32::from(p) - i32::from(q)).pow(2);
        d(x, r) + d(y, g) + d(z, b)
    };
    let level = |v: u8| {
        (0..6)
            .min_by_key(|&i| (i32::from(CUBE[i]) - i32::from(v)).abs())
            .unwrap_or(0)
    };
    let (ri, gi, bi) = (level(r), level(g), level(b));
    let cube = (CUBE[ri], CUBE[gi], CUBE[bi]);
    let mut best = (dist(cube), 16 + 36 * ri as u8 + 6 * gi as u8 + bi as u8);
    for i in 0..24u8 {
        let v = 8 + 10 * i;
        let d = dist((v, v, v));
        if d < best.0 {
            best = (d, 232 + i);
        }
    }
    best.1
}
