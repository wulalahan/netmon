use std::env;
use std::path::PathBuf;

fn main() {
    // 获取项目根目录的lib路径
    let manifest_dir = env::var("CARGO_MANIFEST_DIR").unwrap();
    let lib_path = PathBuf::from(&manifest_dir)
        .parent()
        .unwrap()
        .join("lib");
    
    // 添加库搜索路径
    println!("cargo:rustc-link-search=native={}", lib_path.display());
    
    // 链接必要的库
    println!("cargo:rustc-link-lib=Packet");
    println!("cargo:rustc-link-lib=wpcap");
    println!("cargo:rustc-link-lib=ws2_32");
    println!("cargo:rustc-link-lib=iphlpapi");
}
