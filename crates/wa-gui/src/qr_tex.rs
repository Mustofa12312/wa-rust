use eframe::egui::{Color32, ColorImage, Context, TextureHandle, TextureOptions};
use qrcode::{EcLevel, QrCode};

/// Builds a crisp black-on-white QR code `TextureHandle` for scannable desktop display.
pub fn build_qr_texture(ctx: &Context, payload: &str) -> Option<TextureHandle> {
    let code = QrCode::with_error_correction_level(payload.as_bytes(), EcLevel::M).ok()?;
    let width = code.width();
    let quiet = 4usize;
    let scale = 6usize;
    let side = (width + quiet * 2) * scale;

    let mut pixels = vec![Color32::WHITE; side * side];
    for y in 0..width {
        for x in 0..width {
            if code[(x, y)] == qrcode::Color::Dark {
                let px0 = (x + quiet) * scale;
                let py0 = (y + quiet) * scale;
                for dy in 0..scale {
                    let row = (py0 + dy) * side;
                    for dx in 0..scale {
                        pixels[row + px0 + dx] = Color32::BLACK;
                    }
                }
            }
        }
    }

    let img = ColorImage {
        size: [side, side],
        pixels,
    };
    Some(ctx.load_texture("wa_qr_pairing", img, TextureOptions::NEAREST))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qr_texture_generation_succeeds() {
        let ctx = Context::default();
        let tex = build_qr_texture(&ctx, "2@ref123,noisePub,identPub,advSecret").unwrap();
        assert!(tex.size()[0] > 100);
        assert_eq!(tex.size()[0], tex.size()[1]);
    }
}

/// Loads a downloaded local image file into an `egui::TextureHandle` scaled down if huge.
pub fn load_image_texture(
    ctx: &Context,
    key: &str,
    path: &std::path::Path,
) -> Option<TextureHandle> {
    let dyn_img = image::open(path).ok()?;
    let max_dim = 720;
    let resized = if dyn_img.width() > max_dim || dyn_img.height() > max_dim {
        dyn_img.thumbnail(max_dim, max_dim)
    } else {
        dyn_img
    };
    let rgba = resized.to_rgba8();
    let size = [rgba.width() as usize, rgba.height() as usize];
    let color_img = ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
    Some(ctx.load_texture(key, color_img, TextureOptions::LINEAR))
}
