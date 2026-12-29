use qrcode::render::unicode;
use qrcode::{EcLevel, QrCode};

/// Renders a QR code string into compact Unicode half-blocks (`▀`, `▄`, `█`, ` `) for dark terminals.
pub fn render_qr_unicode(payload: &str) -> String {
    render_qr_unicode_with_invert(payload, false)
}

/// Renders a QR code string, with `invert = true` for light-background terminals.
pub fn render_qr_unicode_with_invert(payload: &str, invert: bool) -> String {
    match QrCode::with_error_correction_level(payload.as_bytes(), EcLevel::L) {
        Ok(code) => {
            let mut renderer = code.render::<unicode::Dense1x2>();
            if invert {
                renderer
                    .dark_color(unicode::Dense1x2::Dark)
                    .light_color(unicode::Dense1x2::Light);
            } else {
                renderer
                    .dark_color(unicode::Dense1x2::Light)
                    .light_color(unicode::Dense1x2::Dark);
            }
            renderer.quiet_zone(true).build()
        }
        Err(e) => format!("QR render error: {e}"),
    }
}
