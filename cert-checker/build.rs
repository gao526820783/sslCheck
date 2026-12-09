use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");

    // 图标资源只在 Windows 需要
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let ico = manifest.join("assets").join("icon.ico");
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));

    // 在 OUT_DIR 生成 .rc；路径中的反斜杠必须转义，否则 rc.exe 会把 \a 之类当成转义符
    let rc = out_dir.join("icon.rc");
    let escaped = ico.display().to_string().replace('\\', "\\\\");
    std::fs::write(&rc, format!("1 ICON \"{escaped}\"\n")).expect("写入 icon.rc 失败");

    // 编译失败必须让构建失败，否则会静默产出没有图标的 exe
    match embed_resource::compile(&rc, embed_resource::NONE) {
        embed_resource::CompilationResult::Ok | embed_resource::CompilationResult::NotWindows => {}
        embed_resource::CompilationResult::NotAttempted(why) => {
            println!("cargo:warning=未写入图标资源：{why}");
        }
        embed_resource::CompilationResult::Failed(why) => {
            panic!("图标资源编译失败：{why}");
        }
    }
}
