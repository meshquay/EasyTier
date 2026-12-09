//! Giga policy: the repository ships no Android release signing material.
//! Release signing reads its keystore and passwords from the environment.

use std::path::{Path, PathBuf};

fn android_project() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../easytier-gui/src-tauri/gen/android")
}

#[test]
fn android_release_signing_material_is_not_bundled() {
    let android = android_project();
    let gradle_file = android.join("app/build.gradle.kts");
    let gradle = std::fs::read_to_string(&gradle_file)
        .unwrap_or_else(|error| panic!("{}: {error}", gradle_file.display()));

    for bundled in ["keystore.properties", "app/upload-keystore.jks"] {
        assert!(
            !android.join(bundled).exists(),
            "{bundled} must not be shipped in the repository"
        );
    }
    assert!(!gradle.contains("keystore.properties"));
    for variable in [
        "EASYTIER_ANDROID_KEYSTORE",
        "EASYTIER_ANDROID_STORE_PASSWORD",
        "EASYTIER_ANDROID_KEY_ALIAS",
        "EASYTIER_ANDROID_KEY_PASSWORD",
    ] {
        assert!(gradle.contains(variable), "gradle must read {variable}");
    }

    let gitignore =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.gitignore"))
            .expect("repository .gitignore");
    for ignored in [
        "easytier-gui/src-tauri/gen/android/keystore.properties",
        "easytier-gui/src-tauri/gen/android/app/*.jks",
    ] {
        assert!(
            gitignore.lines().any(|line| line.trim() == ignored),
            ".gitignore must list {ignored}"
        );
    }
}
