//! The colour tokens against `ui/src/colours.json`, and the nearest colour of
//! the 256-colour palette.

#![allow(clippy::disallowed_methods)]

use ratatui::style::Color;
use rsim_tui::theme::{Depth, Scheme, TOKENS, Theme, colour, nearest, tokens};

#[test]
fn the_tokens_are_the_tokens_of_the_browser_ui() {
    use std::collections::BTreeMap;
    let palettes: BTreeMap<String, BTreeMap<String, String>> =
        serde_json::from_str(include_str!("../../../../ui/src/colours.json")).unwrap();
    // Public terminal tokens in light, dark, darcula and mono.
    let expected = [
        ("ground", [0xF4F5F8, 0x0F1318, 0x1E1F22, 0xF5F5F5]),
        ("surface", [0xFFFFFF, 0x161B22, 0x2B2D30, 0xFFFFFF]),
        ("raise", [0xF8F9FB, 0x1D242D, 0x35373B, 0xFAFAFA]),
        ("selected", [0xEEF3FF, 0x1E2B4A, 0x27374F, 0xE6E6E6]),
        ("rule", [0xE3E6EB, 0x2A323D, 0x43454A, 0xDDDDDD]),
        ("control", [0x858E9C, 0x6E7987, 0x8B9095, 0x878787]),
        ("ink", [0x15191F, 0xE8ECF0, 0xD5D8DD, 0x111111]),
        ("ink-muted", [0x5B6472, 0x9AA4B0, 0xA9ADB2, 0x595959]),
        ("forward", [0x006C78, 0x5FD0D8, 0x8AC0E8, 0x111111]),
        ("reply", [0x6B3FB0, 0xC9A0F5, 0xC7ACE2, 0x606060]),
        ("parameter", [0x7A5A00, 0xF0CE4E, 0xFFC66D, 0x111111]),
        ("deliver", [0x2F6B00, 0xB9E36A, 0xA9C766, 0x111111]),
        ("drop", [0xB3261E, 0xFF8D75, 0xFF9C97, 0x111111]),
        ("action", [0x2F5BEA, 0x3565E0, 0x365880, 0x111111]),
        ("on-action", [0xFFFFFF, 0xFFFFFF, 0xFFFFFF, 0xFFFFFF]),
        ("action-ink", [0x2A52D6, 0x8FB4FF, 0x92BFEC, 0x111111]),
    ];
    let schemes = ["light", "dark", "darcula", "mono"];
    assert_eq!(palettes.len(), schemes.len());
    assert_eq!(TOKENS.len(), expected.len());
    for (i, name) in schemes.into_iter().enumerate() {
        let scheme = Scheme::parse(name).unwrap();
        assert_eq!(scheme.name(), name);
        let terminal: BTreeMap<_, _> = TOKENS.into_iter().zip(tokens(scheme)).collect();
        for (token, colours) in expected {
            let hex = palettes[name][token].strip_prefix('#').unwrap();
            assert_eq!(hex.len(), 6, "{name} {token}");
            assert_eq!(
                u32::from_str_radix(hex, 16).unwrap(),
                colours[i],
                "browser {name} {token}"
            );
            assert_eq!(terminal[token], colours[i], "terminal {name} {token}");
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
