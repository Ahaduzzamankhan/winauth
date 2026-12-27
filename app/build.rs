//! Build script: renders the master WinAuth logo (`assets/icon/winauth.svg`)
//! with resvg/usvg into PNG sizes, assembles a Windows `.ico`, writes a
//! 256 px logo PNG for in-app branding, and embeds the icon as a Win32
//! resource. The SVG in the repository root `assets/icon/` is the single
//! source of truth; no binary icon is committed.

use std::io::Cursor;
use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let svg_path = manifest_dir.join("../assets/icon/winauth.svg");
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR set by Cargo"));
    println!("cargo:rerun-if-changed={}", svg_path.display());
    println!("cargo:rerun-if-changed=build.rs");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        // Still emit the logo PNG so `include_bytes!` works on any platform.
    }

    let svg = std::fs::read_to_string(&svg_path).expect("read assets/icon/winauth.svg");
    let tree = usvg::Tree::from_str(&svg, &usvg::Options::default(), &usvg::Resolvers::default())
        .expect("parse winauth.svg");

    let sizes: [u32; 5] = [16, 32, 48, 128, 256];
    let mut pngs: Vec<(u32, Vec<u8>)> = Vec::new();
    for &size in &sizes {
        let png = render_png(&tree, size);
        if size == 256 {
            std::fs::write(out_dir.join("winauth-logo-256.png"), &png).expect("write logo png");
        }
        pngs.push((size, png));
    }

    // Assemble a PNG-compressed ICO (valid since Windows Vista).
    let ico_path = out_dir.join("winauth.ico");
    write_ico(&ico_path, &pngs);

    // Also drop a copy next to the sources during CI so the artifact set can
    // pick it up as assets/icon/winauth.ico if desired. (Not required.)
    let rc_path = out_dir.join("winauth.rc");
    // RC.EXE interprets backslashes in paths (e.g. \target becomes a tab),
    // so always write the icon path with forward slashes.
    let ico_rc_path = ico_path.display().to_string().replace('\\', "/");
    let rc = format!("1 ICON \"{ico_rc_path}\"\n");
    std::fs::write(&rc_path, rc).expect("write rc file");

    embed_resource::compile(&rc_path, embed_resource::ParamsIncludeDirs([out_dir]))
        .manifest_optional()
        .expect("compile icon resource");
}

fn render_png(tree: &usvg::Tree, size: u32) -> Vec<u8> {
    let svg_size = tree.size();
    let sx = size as f32 / svg_size.width();
    let sy = size as f32 / svg_size.height();
    let transform = resvg::tiny_skia::Transform::from_scale(sx, sy);
    let mut pixmap = resvg::tiny_skia::Pixmap::new(size, size).expect("create pixmap");
    resvg::render(tree, transform, &mut pixmap.as_mut());

    let image = image::RgbaImage::from_raw(size, size, pixmap.data().to_vec())
        .expect("convert pixmap to image");
    let mut cursor = Cursor::new(Vec::new());
    image
        .write_to(&mut cursor, image::ImageFormat::Png)
        .expect("encode logo png");
    cursor.into_inner()
}

fn write_ico(path: &std::path::Path, pngs: &[(u32, Vec<u8>)]) {
    let mut out: Vec<u8> = Vec::new();
    // ICONDIR: reserved, type=1 (icon), count.
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&(pngs.len() as u16).to_le_bytes());

    let header_size = 6 + pngs.len() * 16;
    let mut offset = header_size as u32;
    for (size, data) in pngs {
        let dimension_byte: u8 = if *size >= 256 { 0 } else { *size as u8 };
        out.push(dimension_byte); // width
        out.push(dimension_byte); // height
        out.push(0); // palette colors
        out.push(0); // reserved
        out.extend_from_slice(&1u16.to_le_bytes()); // color planes
        out.extend_from_slice(&32u16.to_le_bytes()); // bits per pixel
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        offset += data.len() as u32;
    }
    for (_, data) in pngs {
        out.extend_from_slice(data);
    }
    std::fs::write(path, out).expect("write ico file");
}
