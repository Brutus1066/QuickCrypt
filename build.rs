//! Build script for QuickCrypt
//! Embeds Windows icon and sets metadata

fn main() {
    #[cfg(windows)]
    {
        if std::path::Path::new("assets/icon.ico").exists() {
            let mut res = winresource::WindowsResource::new();
            res.set_icon("assets/icon.ico");
            res.set("ProductName", "QuickCrypt");
            res.set("FileDescription", "Military-grade offline crypto toolkit");
            res.set("LegalCopyright", "LAZYFROG-kindware.dev - MIT License");
            res.set("CompanyName", "LAZYFROG-kindware.dev");
            if let Err(e) = res.compile() {
                eprintln!("Warning: Failed to embed icon: {}", e);
            }
        }
    }
}
