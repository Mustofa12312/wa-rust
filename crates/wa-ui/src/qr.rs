use qrcode::render::unicode;
use qrcode::QrCode;

/// Renders a QR code string into compact Unicode half-blocks (`▀`, `▄`, `█`, ` `) for terminal display.
pub fn render_qr_unicode(payload: &str) -> String {
    match QrCode::new(payload.as_bytes()) {
        Ok(code) => code
            .render::<unicode::Dense1x2>()
            .dark_color(unicode::Dense1x2::Light)
            .light_color(unicode::Dense1x2::Dark)
            .quiet_zone(true)
            .build(),
        Err(e) => format!("QR render error: {e}"),
    }
}
