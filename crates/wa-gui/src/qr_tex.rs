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

/// Loads a square-cropped circular avatar `TextureHandle` with anti-aliased edge transparency.
pub fn load_circular_avatar_texture(
    ctx: &Context,
    key: &str,
    path: &std::path::Path,
    target_px: u32,
) -> Option<TextureHandle> {
    let dyn_img = image::open(path).ok()?;
    let side = dyn_img.width().min(dyn_img.height());
    let x0 = (dyn_img.width() - side) / 2;
    let y0 = (dyn_img.height() - side) / 2;
    let cropped = dyn_img.crop_imm(x0, y0, side, side).resize_exact(
        target_px,
        target_px,
        image::imageops::FilterType::Triangle,
    );
    let mut rgba = cropped.to_rgba8();
    let half = (target_px as f32) * 0.5;
    let r = half - 0.5;

    for y in 0..target_px {
        for x in 0..target_px {
            let dx = (x as f32 + 0.5) - half;
            let dy = (y as f32 + 0.5) - half;
            let dist = (dx * dx + dy * dy).sqrt();
            let px = rgba.get_pixel_mut(x, y);
            if dist > r + 0.7 {
                px[3] = 0;
            } else if dist > r - 0.7 {
                let alpha = ((r + 0.7 - dist) / 1.4).clamp(0.0, 1.0);
                px[3] = ((px[3] as f32) * alpha) as u8;
            }
        }
    }

    let size = [target_px as usize, target_px as usize];
    let color_img = ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
    Some(ctx.load_texture(key, color_img, TextureOptions::LINEAR))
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
