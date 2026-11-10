//! Design tokens — one source of truth for the app's entire visual system.
//! Apple-HIG-derived dark ramp: layered surfaces that get lighter as they
//! elevate (depth without lines), tinted graphite (never dead gray),
//! pastel-bright semantic colors (the dark-mode rule: lighter and slightly
//! desaturated, never muddier), and ONE accent reserved for interactivity —
//! deliberately distinct from every status color so "can I click this" and
//! "what happened" never smear together.

#[derive(Debug, Clone, Copy)]
#[allow(dead_code)] // the light ramp ships dark-first; tokens exist so the
                    // system-follow toggle later changes one fn, not the app
pub struct Theme {
    // surfaces (lighter = more elevated)
    pub window: u32,   // base
    pub surface: u32,  // feed rows
    pub elevated: u32, // hover, pills, detail popovers
    pub selected: u32, // selection is a value step, never a saturated fill
    pub hairline: u32, // alpha-white separators (rare; spacing is the divider)
    // text
    pub text: u32,
    pub text_2: u32,
    pub text_3: u32,
    // interaction — the only thing allowed to be mint
    pub accent: u32,
    // semantics — allowed/blocked/trial/info, feed rows only
    pub allowed: u32,
    pub blocked: u32,
    pub trial: u32,
    pub info: u32,
}

const fn rgb(r: u32, g: u32, b: u32) -> u32 {
    (r & 0xff) | ((g & 0xff) << 8) | ((b & 0xff) << 16)
}

impl Theme {
    /// The shipping look: cool graphite with a faint green undertone
    /// matching the shield, mint accent (8.4:1 on surface — AA/AAA clear).
    pub const fn dark() -> Self {
        Self {
            window: rgb(0x16, 0x16, 0x1b),
            surface: rgb(0x1e, 0x1e, 0x24),
            elevated: rgb(0x26, 0x26, 0x2d),
            selected: rgb(0x2e, 0x2e, 0x36),
            hairline: rgb(0x33, 0x33, 0x3a), // ~8% white over window
            text: rgb(0xf2, 0xf2, 0xf7),
            text_2: rgb(0x98, 0x98, 0x9f),
            text_3: rgb(0x6a, 0x6a, 0x72),
            accent: rgb(0x66, 0xd9, 0xc2),
            allowed: rgb(0x30, 0xd1, 0x58),
            blocked: rgb(0xff, 0x45, 0x3a),
            trial: rgb(0xff, 0x9f, 0x0a),
            info: rgb(0x0a, 0x84, 0xff),
        }
    }

    /// Light ramp stub — the same token set, second ramp; when light mode
    /// ships (system-follow toggle) only this fn changes.
    #[allow(dead_code)]
    pub const fn light() -> Self {
        Self {
            window: rgb(0xf5, 0xf5, 0xf7),
            surface: rgb(0xff, 0xff, 0xff),
            elevated: rgb(0xee, 0xee, 0xf2),
            selected: rgb(0xe3, 0xe3, 0xe9),
            hairline: rgb(0xd8, 0xd8, 0xde),
            text: rgb(0x1d, 0x1d, 0x24),
            text_2: rgb(0x64, 0x64, 0x6e),
            text_3: rgb(0x9a, 0x9a, 0xa3),
            accent: rgb(0x0d, 0x8a, 0x74),
            allowed: rgb(0x1d, 0x8a, 0x3e),
            blocked: rgb(0xd1, 0x26, 0x1f),
            trial: rgb(0xb2, 0x5e, 0x00),
            info: rgb(0x00, 0x62, 0xcc),
        }
    }
}
