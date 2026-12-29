fn main() {
    #[cfg(windows)]
    {
        if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
            let mut res = winresource::WindowsResource::new();
            res.set_icon("icon.ico");
            let _ = res.compile();

            cc::Build::new()
                .file("src/etw.c")
                .flag_if_supported("/std:c11")
                .warnings(false)
                .compile("etw");
            println!("cargo:rustc-link-lib=advapi32");
            println!("cargo:rustc-link-lib=cfgmgr32");
            println!("cargo:rustc-link-lib=user32");
        }
    }
}
