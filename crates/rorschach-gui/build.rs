use image::{ImageBuffer, Rgba};
use std::path::{Path, PathBuf};

fn ensure_png_icon(manifest_dir: &Path) -> PathBuf {
    let png_path = manifest_dir.join("assets").join("rorschach_icon.png");
    if png_path.exists() {
        return png_path;
    }

    let size: u32 = 256;
    let mut img: ImageBuffer<Rgba<u8>, Vec<u8>> = ImageBuffer::new(size, size);
    let center = (size as f32) / 2.0;

    for y in 0..size {
        for x in 0..size {
            let fx = x as f32;
            let fy = y as f32;
            let dx = (fx - center).abs();
            let dy = fy - center;

            let dist = ((fx - center).powi(2) + (fy - center).powi(2)).sqrt();
            if dist > center - 8.0 {
                img.put_pixel(x, y, Rgba([0, 0, 0, 0]));
                continue;
            }

            let lobe1 = ((dx - 32.0).powi(2) / 760.0) + ((dy + 12.0).powi(2) / 1040.0);
            let lobe2 = ((dx - 52.0).powi(2) / 480.0) + ((dy - 24.0).powi(2) / 880.0);
            let center_bridge = (dx / 72.0) + (dy.abs() / 104.0);

            let is_ink = lobe1 < 1.0 || lobe2 < 1.0 || (dx < 16.0 && center_bridge < 0.85);
            let is_eye = ((dx - 30.0).powi(2) + (dy + 10.0).powi(2)).sqrt() < 11.0;

            if is_eye {
                img.put_pixel(x, y, Rgba([243, 246, 250, 255]));
            } else if is_ink {
                img.put_pixel(x, y, Rgba([15, 20, 26, 255]));
            } else {
                img.put_pixel(x, y, Rgba([243, 246, 250, 255]));
            }
        }
    }

    if let Some(parent) = png_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = img.save(&png_path);
    png_path
}

fn main() {
    slint_build::compile("ui/main.slint").unwrap();

    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let png_path = ensure_png_icon(&manifest_dir);
    println!("cargo:rerun-if-changed={}", png_path.display());

    #[cfg(windows)]
    {
        let mut res = winres::WindowsResource::new();

        if let Ok(img) = image::open(&png_path) {
            let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
            let ico_path = out_dir.join("rorschach.ico");
            let resized = img.resize_exact(256, 256, image::imageops::FilterType::Lanczos3);
            if resized.save(&ico_path).is_ok() {
                res.set_icon(ico_path.to_str().unwrap());
            }
        }

        res.set_manifest(
            r#"
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="requireAdministrator" uiAccess="false" />
      </requestedPrivileges>
    </security>
  </trustInfo>
</assembly>
"#,
        );

        if let Err(e) = res.compile() {
            println!("cargo:warning=No se pudo compilar recursos de Windows (icono/UAC): {}", e);
        }
    }
}