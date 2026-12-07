//! The colour tokens against `ui/src/theme.ts`, and the nearest colour of
//! the 256-colour palette.

#![allow(clippy::disallowed_methods)]

use ratatui::style::Color;
use rsim_tui::theme::{Depth, Scheme, TOKENS, Theme, colour, nearest, tokens};

#[test]
fn the_tokens_are_the_tokens_of_the_browser_ui() {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../ui/src/theme.ts"
    ))
    .unwrap();
    for s in Scheme::ALL {
        let start = text
            .find(&format!("\n  {}: {{\n", s.name()))
            .unwrap_or_else(|| panic!("no scheme {}", s.name()));
        let block = &text[start..];
        let block = &block[..block.find("\n  },").unwrap()];
        for (i, name) in TOKENS.iter().enumerate() {
            let key = if name.contains('-') {
                format!("\n    \"{name}\": \"#")
            } else {
                format!("\n    {name}: \"#")
            };
            let at = block
                .find(&key)
                .unwrap_or_else(|| panic!("no token {name} in {}", s.name()));
            let hex = &block[at + key.len()..at + key.len() + 6];
            assert_eq!(
                u32::from_str_radix(hex, 16).unwrap(),
                tokens(s)[i],
                "{} {name}",
                s.name()
            );
        }
    }
}

#[test]
fn a_colour_is_24_bit_or_the_nearest_colour_of_the_palette() {
    assert_eq!(colour(0x2F5BEA, Depth::True), Color::Rgb(0x2F, 0x5B, 0xEA));
    assert_eq!(nearest(0, 0, 0), 16);
    assert_eq!(nearest(255, 255, 255), 231);
    assert_eq!(nearest(128, 128, 128), 244);
    assert_eq!(nearest(255, 0, 0), 196);
    assert_eq!(colour(0xFF0000, Depth::Indexed), Color::Indexed(196));
    assert_eq!(Depth::of_colorterm(Some("truecolor")), Depth::True);
    assert_eq!(Depth::of_colorterm(Some("24bit")), Depth::True);
    assert_eq!(Depth::of_colorterm(None), Depth::Indexed);
    let t = Theme::new(Scheme::Mono, Depth::True);
    assert_eq!(t.deliver, t.drop);
    assert_eq!(Scheme::parse("darcula"), Some(Scheme::Darcula));
    assert_eq!(Scheme::parse("system"), None);
}
