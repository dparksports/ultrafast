//! ultrafast-app — the standalone native window: the activity feed built
//! for READING. Every color comes from theme.rs (one token source: layered
//! surfaces, one mint accent for interaction, pastel semantics for the
//! feed). The window is a reader, never a second engine: it tails
//! events.jsonl + ultrafast-state.json (the file is the bus) and routes
//! actions through the same journal-ahead CLI the tray and console use.

#![windows_subsystem = "windows"]

use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, POINT, RECT, SIZE, WPARAM};
use windows::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, CreateFontW, CreateSolidBrush, DeleteObject, DrawTextW, Ellipse, EndPaint,
    FillRect, GetDC, GetStockObject, GetTextExtentPoint32W, InvalidateRect, ReleaseDC,
    SelectObject, SetBkMode, SetTextColor, DT_END_ELLIPSIS, DT_SINGLELINE, DT_VCENTER, HDC, HFONT,
    HGDIOBJ, NULL_PEN, PAINTSTRUCT, TRANSPARENT,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Controls::SetScrollInfo;
use windows::Win32::UI::HiDpi::GetDpiForWindow;
use windows::Win32::UI::WindowsAndMessaging::{
    AdjustWindowRect, CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW,
    GetScrollInfo, PostMessageW, PostQuitMessage, RegisterClassW, SetTimer, SetWindowPos,
    ShowWindow, TranslateMessage, SCROLLBAR_CONSTANTS, SCROLLINFO, SIF_ALL, SWP_NOACTIVATE,
    SWP_NOZORDER, SW_SHOW, WHEEL_DELTA, WM_APP, WM_DESTROY, WM_DPICHANGED, WM_ERASEBKGND,
    WM_KEYDOWN, WM_LBUTTONUP, WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_PAINT, WM_SIZE, WM_TIMER, WM_VSCROLL,
    WNDCLASSW, WS_OVERLAPPEDWINDOW, WS_VSCROLL,
};

#[path = "../events.rs"]
#[allow(dead_code)]
mod events;
#[path = "../feed.rs"]
mod feed;
#[path = "../paths.rs"]
#[allow(dead_code)]
mod paths;
#[path = "../theme.rs"]
mod theme;

use feed::{Action, Row, SectionKind};
use theme::Theme;

const WM_NEW_EVENTS: u32 = WM_APP + 1;
const WM_STATE_TICK: u32 = WM_APP + 2;
const TIMER_TICK: usize = 1;
const SB_VERT: i32 = 1; // SB_VERT raw value for SCROLLBAR_CONSTANTS

// ── layout metrics (scaled by dpi/96) ─────────────────────────────────────
const HEADER_H: i32 = 52;
const ROW_H: i32 = 46;
const SECTION_H: i32 = 34;
const MARGIN: i32 = 28;
const CONTENT_MAX_W: i32 = 760; // reading width — never a wall of text
const DOT_D: i32 = 7;

struct Fonts {
    title: HFONT,   // 18 semibold
    section: HFONT, // 11 semibold
    body: HFONT,    // 15
    body_2: HFONT,  // 13 (secondary)
    mono: HFONT,    // 12 mono
    pill: HFONT,    // 13 semibold
}

struct LaidRow {
    y: i32, // document-space top
    h: i32,
    row: Row,
    buttons: Vec<(String, Action, RECT)>, // document-space rects
}

struct Ui {
    hwnd: HWND,
    fonts: Fonts,
    theme: Theme,
    scale: i32, // percent (100 = 96dpi)
    rows: Vec<Row>,
    layout: Vec<LaidRow>,
    total_h: i32,
    scroll_y: i32,
    client_w: i32,
    client_h: i32,
    pending_new: usize,
    hover: Option<(usize, usize)>,
    status: String,
    mouse: POINT,
}

// wnd_proc and paint run on the UI thread only; watchers just PostMessage.
thread_local! {
    static UI: std::cell::RefCell<Option<Ui>> = const { std::cell::RefCell::new(None) };
}

fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn cli_path() -> PathBuf {
    let p = exe_dir().join("ultrafast.exe");
    if p.exists() {
        p
    } else {
        PathBuf::from("ultrafast.exe")
    }
}

fn run_cli(args: &[&str]) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let _ = Command::new(cli_path())
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn make_font(dpi: u32, pt: i32, weight: i32, face: PCWSTR) -> HFONT {
    unsafe {
        let h = -((pt as i64 * dpi as i64) / 72) as i32;
        CreateFontW(
            h, 0, 0, 0, weight, 0, 0, 0, 1, /*DEFAULT_CHARSET*/
            0, 0, 5, /*CLEARTYPE*/
            0, face,
        )
    }
}

/// The full font set for one DPI; rebuilt on WM_DPICHANGED (the old set is
/// deleted after the swap).
fn make_fonts(dpi: u32) -> Fonts {
    Fonts {
        title: make_font(dpi, 18, 600, w!("Segoe UI Variable Display")),
        section: make_font(dpi, 11, 600, w!("Segoe UI Variable Text")),
        body: make_font(dpi, 15, 400, w!("Segoe UI Variable Text")),
        body_2: make_font(dpi, 13, 400, w!("Segoe UI Variable Text")),
        mono: make_font(dpi, 12, 400, w!("Cascadia Mono")),
        pill: make_font(dpi, 13, 600, w!("Segoe UI Variable Text")),
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ── shared chrome rects (pure: paint and hit-test agree by construction) ──

fn pause_rect(ui: &Ui, label_w: i32) -> RECT {
    let s = ui.scale;
    let w = label_w + 36 * s / 100;
    let h = 32 * s / 100;
    RECT {
        left: ui.client_w - MARGIN * s / 100 - w,
        top: (HEADER_H * s / 100 - h) / 2,
        right: ui.client_w - MARGIN * s / 100,
        bottom: (HEADER_H * s / 100 - h) / 2 + h,
    }
}

fn pill_rect(ui: &Ui, label_w: i32) -> RECT {
    let w = label_w + 36 * ui.scale / 100;
    RECT {
        left: (ui.client_w - w) / 2,
        top: ui.client_h - 46 * ui.scale / 100,
        right: (ui.client_w + w) / 2,
        bottom: ui.client_h - 14 * ui.scale / 100,
    }
}

fn in_rect(rc: &RECT, pt: &POINT) -> bool {
    pt.x >= rc.left && pt.x < rc.right && pt.y >= rc.top && pt.y < rc.bottom
}

// ── layout ────────────────────────────────────────────────────────────────

fn relayout(ui: &mut Ui) {
    unsafe {
        let hdc = GetDC(ui.hwnd);
        let s = ui.scale;
        let cw = content_w(ui);
        let cx = (ui.client_w - cw) / 2;
        let mut y = HEADER_H * s / 100;
        let mut layout = Vec::with_capacity(ui.rows.len());

        for row in ui.rows.clone() {
            let mut buttons = Vec::new();
            let defs: Vec<(String, Action)> = match &row {
                Row::Gate { ip, .. } => vec![
                    (
                        "Keep working".into(),
                        Action::KeepWorking { ip: ip.clone() },
                    ),
                    (
                        "Keep blocked".into(),
                        Action::KeepBlocked { ip: ip.clone() },
                    ),
                ],
                Row::Demoted { ip, .. } => {
                    vec![("Block again".into(), Action::BlockAgain { ip: ip.clone() })]
                }
                _ => Vec::new(),
            };
            if !defs.is_empty() {
                let mut bx = cx + cw;
                for (label, act) in defs {
                    let w = measure(hdc, &ui.fonts.pill, &label) + 34 * s / 100;
                    bx -= w + 8 * s / 100;
                    let top = y + (ROW_H * s / 100 - 28 * s / 100) / 2;
                    buttons.push((
                        label,
                        act,
                        RECT {
                            left: bx,
                            top,
                            right: bx + w,
                            bottom: top + 28 * s / 100,
                        },
                    ));
                }
            }
            let h = match row {
                Row::Section { .. } => SECTION_H * s / 100,
                Row::Change { .. } => 30 * s / 100,
                _ => ROW_H * s / 100,
            };
            y += h;
            layout.push(LaidRow {
                y: y - h,
                h,
                row,
                buttons,
            });
        }
        ReleaseDC(ui.hwnd, hdc);
        ui.total_h = y.max(1);
        ui.layout = layout;
    }
    clamp_scroll(ui);
    update_scrollbar(ui);
}

fn content_w(ui: &Ui) -> i32 {
    let s = ui.scale;
    (CONTENT_MAX_W * s / 100)
        .min(ui.client_w - 2 * MARGIN * s / 100)
        .max(200)
}

fn clamp_scroll(ui: &mut Ui) {
    let max = scroll_max(ui);
    ui.scroll_y = ui.scroll_y.clamp(0, max);
}

fn scroll_max(ui: &Ui) -> i32 {
    (ui.total_h - ui.client_h + HEADER_H * ui.scale / 100).max(0)
}

fn at_bottom(ui: &Ui) -> bool {
    ui.scroll_y >= scroll_max(ui) - 4
}

fn update_scrollbar(ui: &Ui) {
    unsafe {
        // nMax includes the header offset: scroll positions are
        // document-space and the track range must reach the same maximum
        // clamp_scroll allows, or the thumb can never sit at true bottom.
        let si = SCROLLINFO {
            cbSize: std::mem::size_of::<SCROLLINFO>() as u32,
            fMask: SIF_ALL,
            nMin: 0,
            nMax: ui.total_h + HEADER_H * ui.scale / 100,
            nPage: ui.client_h.max(1) as u32,
            nPos: ui.scroll_y,
            nTrackPos: 0,
        };
        let _ = SetScrollInfo(ui.hwnd, SCROLLBAR_CONSTANTS(SB_VERT), &si, true);
    }
}

// ── painting ──────────────────────────────────────────────────────────────

fn draw_text_h(hdc: HDC, s: &str, font: HFONT, color: u32, rc: &RECT) {
    unsafe {
        let old = SelectObject(hdc, font);
        SetTextColor(hdc, COLORREF(color));
        SetBkMode(hdc, TRANSPARENT);
        let mut buf = wide(s);
        let mut r = *rc;
        DrawTextW(
            hdc,
            &mut buf,
            &mut r,
            DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
        );
        SelectObject(hdc, old);
    }
}

fn fill(hdc: HDC, rc: &RECT, color: u32) {
    unsafe {
        let br = CreateSolidBrush(COLORREF(color));
        FillRect(hdc, rc, br);
        let _ = DeleteObject(br);
    }
}

fn measure(hdc: HDC, font: &HFONT, s: &str) -> i32 {
    unsafe {
        let old = SelectObject(hdc, *font);
        let buf: Vec<u16> = s.encode_utf16().collect();
        let mut sz = SIZE::default();
        let _ = GetTextExtentPoint32W(hdc, &buf, &mut sz);
        SelectObject(hdc, old);
        sz.cx
    }
}

/// Rounded pill: filled with elevated/selected, no outline (NULL_PEN).
fn pill(hdc: HDC, rc: &RECT, theme: &Theme, hovered: bool) {
    unsafe {
        let color = if hovered {
            theme.selected
        } else {
            theme.elevated
        };
        let br = CreateSolidBrush(COLORREF(color));
        let null_pen = GetStockObject(NULL_PEN);
        let oldb = SelectObject(hdc, br);
        let oldp = SelectObject(hdc, null_pen);
        let _ = windows::Win32::Graphics::Gdi::RoundRect(
            hdc,
            rc.left,
            rc.top,
            rc.right,
            rc.bottom,
            rc.bottom - rc.left,
            rc.bottom - rc.top,
        );
        SelectObject(hdc, oldb);
        SelectObject(hdc, oldp);
        let _ = DeleteObject(br);
    }
}

fn dot(hdc: HDC, x: i32, cy: i32, color: u32) {
    unsafe {
        let br = CreateSolidBrush(COLORREF(color));
        let null_pen: HGDIOBJ = GetStockObject(NULL_PEN);
        let oldb = SelectObject(hdc, br);
        let oldp = SelectObject(hdc, null_pen);
        let _ = Ellipse(hdc, x, cy - DOT_D, x + DOT_D, cy + DOT_D);
        SelectObject(hdc, oldb);
        SelectObject(hdc, oldp);
        let _ = DeleteObject(br);
    }
}

fn paint(hwnd: HWND) {
    unsafe {
        let mut ps = PAINTSTRUCT::default();
        let hdc = BeginPaint(hwnd, &mut ps);
        UI.with(|cell| {
            let Ok(mut guard) = cell.try_borrow_mut() else {
                return;
            };
            let Some(ui) = guard.as_mut() else { return };
            let th = &ui.theme;
            let s = ui.scale;

            fill(
                hdc,
                &RECT {
                    left: 0,
                    top: 0,
                    right: ui.client_w,
                    bottom: ui.client_h,
                },
                th.window,
            );

            // ── header ─────────────────────────────────────────────────
            draw_text_h(
                hdc,
                "ultrafast",
                ui.fonts.title,
                th.text,
                &RECT {
                    left: MARGIN * s / 100,
                    top: 8 * s / 100,
                    right: MARGIN * s / 100 + 120 * s / 100,
                    bottom: HEADER_H * s / 100 - 8,
                },
            );
            draw_text_h(
                hdc,
                &ui.status,
                ui.fonts.body_2,
                th.text_2,
                &RECT {
                    left: MARGIN * s / 100 + 120 * s / 100,
                    top: 8 * s / 100,
                    right: ui.client_w - 240 * s / 100,
                    bottom: HEADER_H * s / 100 - 8,
                },
            );
            let plw = measure(hdc, &ui.fonts.pill, "Pause 1 hour");
            let prc = pause_rect(ui, plw);
            pill(hdc, &prc, th, in_rect(&prc, &ui.mouse));
            draw_text_h(
                hdc,
                "Pause 1 hour",
                ui.fonts.pill,
                th.accent,
                &RECT {
                    left: prc.left + 18 * s / 100,
                    top: prc.top,
                    right: prc.right - 4,
                    bottom: prc.bottom,
                },
            );
            fill(
                hdc,
                &RECT {
                    left: 0,
                    top: HEADER_H * s / 100 - 1,
                    right: ui.client_w,
                    bottom: HEADER_H * s / 100,
                },
                th.hairline,
            );

            // ── feed (centered reading column) ────────────────────────
            let cw = content_w(ui);
            let cx = (ui.client_w - cw) / 2;
            let hdr_h = HEADER_H * s / 100;
            let now = now_unix();

            for (i, lr) in ui.layout.iter().enumerate() {
                let top = lr.y - ui.scroll_y;
                let bottom = top + lr.h;
                if bottom < hdr_h || top > ui.client_h {
                    continue;
                }
                let row_rc = RECT {
                    left: cx,
                    top,
                    right: cx + cw,
                    bottom,
                };
                let hovered_row = ui.mouse.y >= top && ui.mouse.y < bottom && ui.mouse.y >= hdr_h;
                match &lr.row {
                    Row::Section {
                        kind,
                        title,
                        subtitle,
                    } => {
                        let color = match kind {
                            SectionKind::Working => th.allowed,
                            SectionKind::Blocked => th.blocked,
                            SectionKind::Changes => th.text_2,
                        };
                        dot(hdc, cx, top + lr.h / 2, color);
                        draw_text_h(
                            hdc,
                            title,
                            ui.fonts.section,
                            color,
                            &RECT {
                                left: cx + DOT_D + 10 * s / 100,
                                top,
                                right: cx + cw / 2,
                                bottom,
                            },
                        );
                        if !subtitle.is_empty() {
                            draw_text_h(
                                hdc,
                                subtitle,
                                ui.fonts.section,
                                th.text_3,
                                &RECT {
                                    left: cx + cw / 2 + 8 * s / 100,
                                    top,
                                    right: cx + cw,
                                    bottom,
                                },
                            );
                        }
                    }
                    Row::Gate { t, ip, app, until } => {
                        fill(
                            hdc,
                            &row_rc,
                            if hovered_row { th.surface } else { th.window },
                        );
                        dot(hdc, cx, top + lr.h / 2, th.allowed);
                        draw_text_h(
                            hdc,
                            &format!("{}  {app}  →  {ip}", feed::ago(*t, now)),
                            ui.fonts.body,
                            th.text,
                            &RECT {
                                left: cx + DOT_D + 14 * s / 100,
                                top,
                                right: cx + cw - 380 * s / 100,
                                bottom,
                            },
                        );
                        let mins = until.saturating_sub(now) / 60;
                        draw_text_h(
                            hdc,
                            &format!("{mins} min left, then it re-blocks itself"),
                            ui.fonts.body_2,
                            th.allowed,
                            &RECT {
                                left: cx + DOT_D + 14 * s / 100 + 260 * s / 100,
                                top,
                                right: cx + cw - 40,
                                bottom,
                            },
                        );
                    }
                    Row::Demoted { t, intent, app, .. } => {
                        fill(
                            hdc,
                            &row_rc,
                            if hovered_row { th.surface } else { th.window },
                        );
                        dot(hdc, cx, top + lr.h / 2, th.trial);
                        draw_text_h(
                            hdc,
                            &format!(
                                "{}  your new block of “{intent}” was stopping {app} — removed",
                                feed::ago(*t, now)
                            ),
                            ui.fonts.body,
                            th.text,
                            &RECT {
                                left: cx + DOT_D + 14 * s / 100,
                                top,
                                right: cx + cw - 170 * s / 100,
                                bottom,
                            },
                        );
                    }
                    Row::BlockedAgg { app, ip, count, .. } => {
                        fill(
                            hdc,
                            &row_rc,
                            if hovered_row { th.surface } else { th.window },
                        );
                        draw_text_h(
                            hdc,
                            &format!("{app} → {ip}"),
                            ui.fonts.body,
                            th.text_2,
                            &RECT {
                                left: cx + DOT_D + 14 * s / 100,
                                top,
                                right: cx + cw - 170 * s / 100,
                                bottom,
                            },
                        );
                        if *count > 1 {
                            draw_text_h(
                                hdc,
                                &format!("{} attempts", count),
                                ui.fonts.mono,
                                th.text_3,
                                &RECT {
                                    left: cx + cw - 160 * s / 100,
                                    top,
                                    right: cx + cw,
                                    bottom,
                                },
                            );
                        }
                    }
                    Row::Change { t, text } => {
                        draw_text_h(
                            hdc,
                            &format!("{}  {text}", feed::ago(*t, now)),
                            ui.fonts.body_2,
                            th.text_2,
                            &RECT {
                                left: cx + DOT_D + 14 * s / 100,
                                top,
                                right: cx + cw,
                                bottom,
                            },
                        );
                    }
                }
                // inline action pills (document-space rects shifted by scroll)
                for (bi, (label, _, brc)) in lr.buttons.iter().enumerate() {
                    let wrc = RECT {
                        left: brc.left,
                        top: brc.top - ui.scroll_y,
                        right: brc.right,
                        bottom: brc.bottom - ui.scroll_y,
                    };
                    pill(hdc, &wrc, th, ui.hover == Some((i, bi)));
                    draw_text_h(
                        hdc,
                        label,
                        ui.fonts.pill,
                        th.accent,
                        &RECT {
                            left: wrc.left + 17 * s / 100,
                            top: wrc.top,
                            right: wrc.right - 4,
                            bottom: wrc.bottom,
                        },
                    );
                }
            }

            // ── "N new ↓" pill — only while the reader is behind ──────
            if ui.pending_new > 0 {
                let label = format!("{} new ↓", ui.pending_new);
                let lw = measure(hdc, &ui.fonts.pill, &label);
                let nrc = pill_rect(ui, lw);
                pill(hdc, &nrc, th, in_rect(&nrc, &ui.mouse));
                draw_text_h(
                    hdc,
                    &label,
                    ui.fonts.pill,
                    th.accent,
                    &RECT {
                        left: nrc.left + 18 * s / 100,
                        top: nrc.top,
                        right: nrc.right - 4,
                        bottom: nrc.bottom,
                    },
                );
            }
        });
        let _ = EndPaint(hwnd, &ps);
    }
}

// ── interaction ───────────────────────────────────────────────────────────

fn hit_button(ui: &Ui, pt: POINT) -> Option<(usize, usize)> {
    let doc = POINT {
        x: pt.x,
        y: pt.y + ui.scroll_y,
    };
    for (i, lr) in ui.layout.iter().enumerate() {
        if doc.y >= lr.y && doc.y < lr.y + lr.h {
            for (bi, (_, _, brc)) in lr.buttons.iter().enumerate() {
                if in_rect(brc, &doc) {
                    return Some((i, bi));
                }
            }
        }
    }
    None
}

fn on_click(hwnd: HWND, pt: POINT) {
    #[allow(clippy::question_mark)] // early-return closures, not fallible fns
    let clicked: Option<Option<Action>> = UI.with(|cell| {
        let Ok(guard) = cell.try_borrow() else {
            return None;
        };
        let Some(ui) = guard.as_ref() else {
            return None;
        };
        // Chrome pills are hit-tested with the SAME measured widths the
        // painter uses (same DC, same font), so the clickable rect and the
        // painted rect can never drift apart.
        let (prc, nrc) = unsafe {
            let hdc = GetDC(ui.hwnd);
            let plw = measure(hdc, &ui.fonts.pill, "Pause 1 hour");
            let prc = pause_rect(ui, plw);
            let nrc = (ui.pending_new > 0).then(|| {
                let label = format!("{} new \u{2193}", ui.pending_new);
                pill_rect(ui, measure(hdc, &ui.fonts.pill, &label))
            });
            ReleaseDC(ui.hwnd, hdc);
            (prc, nrc)
        };
        if in_rect(&prc, &pt) {
            return Some(None);
        }
        if nrc.is_some_and(|rc| in_rect(&rc, &pt)) {
            // handled by caller via the pending flag sentinel
            return Some(None);
        }
        hit_button(ui, pt).map(|(i, b)| Some(ui.layout[i].buttons[b].1.clone()))
    });

    // Actions route through the CLI against the canonical state file, the
    // same one the engine re-reads every tick.
    let state_arg = paths::state_default().to_string_lossy().into_owned();
    match clicked {
        Some(Some(Action::KeepWorking { ip })) => {
            run_cli(&["--unblock", &ip, "--state", &state_arg])
        }
        Some(Some(Action::KeepBlocked { ip })) => {
            run_cli(&["--reblock", &ip, "--state", &state_arg])
        }
        Some(Some(Action::BlockAgain { ip })) => run_cli(&[
            "--block-ip",
            &ip,
            "--note",
            "re-added from activity",
            "--state",
            &state_arg,
        ]),
        Some(None) => {
            // pause pill or new-events pill — header position decides
            let in_header = pt.y < HEADER_H;
            if in_header {
                run_cli(&["--pause", "--for", "60", "--state", &state_arg]);
            } else {
                UI.with(|cell| {
                    if let Ok(mut guard) = cell.try_borrow_mut() {
                        if let Some(ui) = guard.as_mut() {
                            ui.pending_new = 0;
                            ui.scroll_y = i32::MAX;
                            clamp_scroll(ui);
                            update_scrollbar(ui);
                        }
                    }
                });
                unsafe {
                    let _ = InvalidateRect(hwnd, None, false);
                }
            }
        }
        _ => {}
    }
}

// ── data refresh ──────────────────────────────────────────────────────────

fn refresh_events(hwnd: HWND, count: usize) {
    // The canonical stream the engine writes (pinned explicitly at spawn
    // by the tray), so the reader always watches the real bus.
    let path = paths::events_default();
    let evs = events::recent(&path, 60 * 60, now_unix());
    UI.with(|cell| {
        if let Ok(mut guard) = cell.try_borrow_mut() {
            if let Some(ui) = guard.as_mut() {
                let was_bottom = at_bottom(ui);
                ui.rows = feed::build(&evs, now_unix());
                relayout(ui);
                if was_bottom {
                    ui.scroll_y = i32::MAX;
                    clamp_scroll(ui);
                    update_scrollbar(ui);
                } else {
                    ui.pending_new += count;
                }
            }
        }
    });
    unsafe {
        let _ = InvalidateRect(hwnd, None, false);
    }
}

fn refresh_status(hwnd: HWND) {
    let path = paths::state_default();
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => {
            let st: Option<serde_json::Value> = serde_json::from_str(&t).ok();
            let blocked = st
                .as_ref()
                .and_then(|s| s["blocked"].as_object())
                .map(|o| o.len())
                .unwrap_or(0);
            let paused = st
                .as_ref()
                .and_then(|s| s["paused_until_unix"].as_u64())
                .map(|u| u > now_unix())
                .unwrap_or(false);
            if paused {
                format!("PAUSED — {blocked} targets held, re-arms itself")
            } else {
                format!("protecting — {blocked} targets")
            }
        }
        Err(_) => "starting…".into(),
    };
    UI.with(|cell| {
        if let Ok(mut guard) = cell.try_borrow_mut() {
            if let Some(ui) = guard.as_mut() {
                ui.status = text;
            }
        }
    });
    unsafe {
        let _ = InvalidateRect(hwnd, None, false);
    }
}

// ── window proc ───────────────────────────────────────────────────────────

unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_PAINT => {
            paint(hwnd);
            LRESULT(0)
        }
        WM_ERASEBKGND => LRESULT(1), // we own every pixel
        WM_SIZE => {
            UI.with(|cell| {
                if let Ok(mut guard) = cell.try_borrow_mut() {
                    if let Some(ui) = guard.as_mut() {
                        ui.client_w = (lp.0 & 0xFFFF) as i32;
                        ui.client_h = ((lp.0 >> 16) & 0xFFFF) as i32;
                        relayout(ui);
                    }
                }
            });
            let _ = InvalidateRect(hwnd, None, true);
            LRESULT(0)
        }
        WM_VSCROLL | WM_MOUSEWHEEL => {
            let s = UI.with(|cell| {
                let Ok(guard) = cell.try_borrow() else {
                    return (0, 0, 0, false);
                };
                let Some(ui) = guard.as_ref() else {
                    return (0, 0, 0, false);
                };
                (ui.scroll_y, scroll_max(ui), ui.scale, at_bottom(ui))
            });
            let (cur, max, scale, was_bottom) = s;
            let mut next = cur;
            if msg == WM_MOUSEWHEEL {
                let wheel = ((wp.0 >> 16) & 0xFFFF) as u16 as i16 as i32;
                next = cur - wheel * 3 * ROW_H * scale / 100 / WHEEL_DELTA as i32;
            } else {
                match (wp.0 & 0xFFFF) as i32 {
                    0 => next = cur - ROW_H * 3 * scale / 100, // SB_LINEUP
                    1 => next = cur + ROW_H * 3 * scale / 100, // SB_LINEDOWN
                    2 => next = cur - ui_page_h(),             // SB_PAGEUP
                    3 => next = cur + ui_page_h(),             // SB_PAGEDOWN
                    4 | 5 => {
                        // SB_THUMBPOSITION / SB_THUMBTRACK
                        let mut si = SCROLLINFO {
                            cbSize: std::mem::size_of::<SCROLLINFO>() as u32,
                            fMask: SIF_ALL,
                            ..Default::default()
                        };
                        if GetScrollInfo(hwnd, SCROLLBAR_CONSTANTS(SB_VERT), &mut si).is_ok() {
                            next = si.nTrackPos as i32;
                        }
                    }
                    6 => next = max, // SB_BOTTOM
                    7 => next = 0,   // SB_TOP
                    _ => {}
                }
            }
            UI.with(|cell| {
                if let Ok(mut guard) = cell.try_borrow_mut() {
                    if let Some(ui) = guard.as_mut() {
                        ui.scroll_y = next;
                        clamp_scroll(ui);
                        update_scrollbar(ui);
                        if at_bottom(ui) {
                            ui.pending_new = 0; // caught up — resume following
                        }
                    }
                }
            });
            let _ = was_bottom;
            let _ = InvalidateRect(hwnd, None, false);
            LRESULT(0)
        }
        WM_KEYDOWN => {
            // Only the scrolling keys are ours; everything else goes to
            // DefWindowProc so system shortcuts keep working.
            let key = (wp.0 & 0xFF) as i32;
            let page = ui_page_h();
            let step = match key {
                38 => -ROW_H,   // VK_UP
                40 => ROW_H,    // VK_DOWN
                33 => -page,    // VK_PRIOR (PageUp)
                34 => page,     // VK_NEXT (PageDown)
                36 => i32::MIN, // VK_HOME -> top
                35 => i32::MAX, // VK_END -> bottom (caught up)
                _ => 0,
            };
            if step == 0 {
                return DefWindowProcW(hwnd, msg, wp, lp);
            }
            UI.with(|cell| {
                if let Ok(mut guard) = cell.try_borrow_mut() {
                    if let Some(ui) = guard.as_mut() {
                        ui.scroll_y = if step == i32::MIN {
                            0
                        } else {
                            ui.scroll_y.saturating_add(step)
                        };
                        clamp_scroll(ui);
                        update_scrollbar(ui);
                        if at_bottom(ui) {
                            ui.pending_new = 0; // caught up - resume following
                        }
                    }
                }
            });
            let _ = InvalidateRect(hwnd, None, false);
            LRESULT(0)
        }
        WM_DPICHANGED => {
            // Per-monitor DPI change (monitor switch, settings change):
            // rebuild every DPI-derived resource (scale + fonts) and adopt
            // the system's suggested window rect.
            let dpi_x = (wp.0 & 0xFFFF) as u32;
            let suggested = &*(lp.0 as *const RECT);
            let _ = SetWindowPos(
                hwnd,
                None,
                suggested.left,
                suggested.top,
                suggested.right - suggested.left,
                suggested.bottom - suggested.top,
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
            let dpi = dpi_x.max(96);
            UI.with(|cell| {
                if let Ok(mut guard) = cell.try_borrow_mut() {
                    if let Some(ui) = guard.as_mut() {
                        ui.scale = (dpi * 100 / 96) as i32;
                        let old = std::mem::replace(&mut ui.fonts, make_fonts(dpi));
                        for f in [
                            old.title,
                            old.section,
                            old.body,
                            old.body_2,
                            old.mono,
                            old.pill,
                        ] {
                            let _ = DeleteObject(f);
                        }
                        relayout(ui);
                    }
                }
            });
            let _ = InvalidateRect(hwnd, None, true);
            LRESULT(0)
        }
        WM_MOUSEMOVE => {
            let pt = POINT {
                x: (lp.0 & 0xFFFF) as i16 as i32,
                y: ((lp.0 >> 16) & 0xFFFF) as i16 as i32,
            };
            UI.with(|cell| {
                if let Ok(mut guard) = cell.try_borrow_mut() {
                    if let Some(ui) = guard.as_mut() {
                        ui.mouse = pt;
                        ui.hover = hit_button(ui, pt);
                    }
                }
            });
            let _ = InvalidateRect(hwnd, None, false);
            LRESULT(0)
        }
        WM_LBUTTONUP => {
            let pt = POINT {
                x: (lp.0 & 0xFFFF) as i16 as i32,
                y: ((lp.0 >> 16) & 0xFFFF) as i16 as i32,
            };
            on_click(hwnd, pt);
            LRESULT(0)
        }
        WM_TIMER => {
            let _ = InvalidateRect(hwnd, None, false); // countdowns tick
            LRESULT(0)
        }
        WM_NEW_EVENTS => {
            refresh_events(hwnd, wp.0);
            LRESULT(0)
        }
        WM_STATE_TICK => {
            refresh_status(hwnd);
            LRESULT(0)
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

fn ui_page_h() -> i32 {
    UI.with(|cell| {
        let Ok(guard) = cell.try_borrow() else {
            return 600;
        };
        let Some(ui) = guard.as_ref() else { return 600 };
        ui.client_h.max(1)
    })
}

// ── watchers ──────────────────────────────────────────────────────────────

struct SendHwnd(HWND);
unsafe impl Send for SendHwnd {}
fn watch_events(h: SendHwnd) {
    // The canonical stream the engine writes - not a guess from this
    // process's directory.
    let path = paths::events_default();
    let boot = now_unix();
    let mut offset: usize = 0;
    let mut first = true;
    loop {
        if let Ok(mut f) = std::fs::File::open(&path) {
            let mut text = String::new();
            if f.read_to_string(&mut text).is_ok() {
                if text.len() >= offset {
                    let fresh = &text[offset..];
                    // The startup window was already rendered by
                    // refresh_events; the first read establishes the tail
                    // position and reports only events from THIS session,
                    // so history never inflates the "N new" pill.
                    let n = if first {
                        fresh
                            .lines()
                            .filter(|l| !l.trim().is_empty())
                            .filter(|l| {
                                serde_json::from_str::<events::Event>(l)
                                    .map(|e| e.t() >= boot)
                                    .unwrap_or(false)
                            })
                            .count()
                    } else {
                        fresh.lines().filter(|l| !l.trim().is_empty()).count()
                    };
                    offset = text.len();
                    first = false;
                    if n > 0 {
                        let _ = unsafe { PostMessageW(h.0, WM_NEW_EVENTS, WPARAM(n), LPARAM(0)) };
                    }
                } else {
                    offset = 0; // truncated/replaced
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
}

fn watch_state(h: SendHwnd) {
    loop {
        let _ = unsafe { PostMessageW(h.0, WM_STATE_TICK, WPARAM(0), LPARAM(0)) };
        std::thread::sleep(std::time::Duration::from_secs(3));
    }
}

// ── main ──────────────────────────────────────────────────────────────────

/// True when another process in this session already holds the name.
/// The mutex handle is intentionally leaked so it outlives the message
/// pump; window classes are per-process, so RegisterClassW alone cannot
/// guard against a second launch.
fn already_running(name: PCWSTR) -> bool {
    use windows::Win32::System::Threading::{
        CreateMutexW, OpenMutexW, SYNCHRONIZATION_ACCESS_RIGHTS,
    };
    // SYNCHRONIZE (0x00100000): enough access to ask "does it exist".
    const SYNCHRONIZE: SYNCHRONIZATION_ACCESS_RIGHTS = SYNCHRONIZATION_ACCESS_RIGHTS(0x0010_0000);
    unsafe {
        if OpenMutexW(SYNCHRONIZE, false, name).is_ok() {
            return true;
        }
        CreateMutexW(None, true, name).is_ok_and(|h| !h.is_invalid())
    }
}

fn main() {
    unsafe {
        // One window, ever; the reader must never compete with itself.
        if already_running(w!("Local\\ultrafast-app")) {
            std::process::exit(0);
        }
        let hinst = GetModuleHandleW(None).unwrap_or_default();
        let class_name = w!("ultrafast_app");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(wnd_proc),
            hInstance: hinst.into(),
            lpszClassName: class_name,
            ..Default::default()
        };
        if RegisterClassW(&wc) == 0 {
            std::process::exit(0); // same-process re-registration only; the
                                   // cross-process guard is the named mutex
        }

        let mut rc = RECT {
            left: 0,
            top: 0,
            right: 980,
            bottom: 680,
        };
        let _ = AdjustWindowRect(&mut rc, WS_OVERLAPPEDWINDOW, false);
        let Ok(hwnd) = CreateWindowExW(
            Default::default(),
            class_name,
            w!("ultrafast"),
            WS_OVERLAPPEDWINDOW | WS_VSCROLL,
            60,
            60,
            rc.right - rc.left,
            rc.bottom - rc.top,
            None,
            None,
            windows::Win32::Foundation::HINSTANCE(hinst.0),
            None,
        ) else {
            std::process::exit(0);
        };

        // Dark titlebar via DWM; the client paints the token base, so depth
        // comes from the surface ramp, not translucency.
        let dark: i32 = 1;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            &dark as *const i32 as _,
            4,
        );

        let dpi = GetDpiForWindow(hwnd).max(96);
        let scale = (dpi * 100 / 96) as i32;
        let fonts = make_fonts(dpi);

        UI.with(|cell| {
            *cell.borrow_mut() = Some(Ui {
                hwnd,
                fonts,
                theme: Theme::dark(),
                scale,
                rows: Vec::new(),
                layout: Vec::new(),
                total_h: 1,
                scroll_y: 0,
                client_w: 940,
                client_h: 620,
                pending_new: 0,
                hover: None,
                status: "starting…".into(),
                mouse: POINT::default(),
            });
        });

        refresh_events(hwnd, 0);
        refresh_status(hwnd);
        SetTimer(hwnd, TIMER_TICK, 5000, None);

        let h1 = SendHwnd(hwnd);
        std::thread::spawn(move || watch_events(h1));
        let h2 = SendHwnd(hwnd);
        std::thread::spawn(move || watch_state(h2));

        let _ = ShowWindow(hwnd, SW_SHOW);
        let mut msg = windows::Win32::UI::WindowsAndMessaging::MSG::default();
        loop {
            let r = GetMessageW(&mut msg, None, 0, 0);
            if r.0 <= 0 {
                break;
            }
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}
