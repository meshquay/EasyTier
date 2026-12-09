pub const MANUAL_CONNECTOR_RECONNECT_INTERVAL_MS: u64 = 1000;

pub const OSPF_UPDATE_MY_GLOBAL_FOREIGN_NETWORK_INTERVAL_SEC: u64 = 10;

pub const MAX_DIRECT_CONNS_PER_PEER_IN_FOREIGN_NETWORK: u32 = 3;

pub const DIRECT_CONNECT_TO_PUBLIC_SERVER: bool = true;

// must make it true in future.
pub const HMAC_SECRET_DIGEST: bool = false;

pub const WIN_SERVICE_WORK_DIR_REG_KEY: &str = "SOFTWARE\\EasyTier\\Service\\WorkDir";

pub const EASYTIER_VERSION: &str = git_version::git_version!(
    args = ["--abbrev=8", "--always", "--dirty=~"],
    prefix = concat!(env!("CARGO_PKG_VERSION"), "-"),
    suffix = env!("EASYTIER_COMMIT_DATE"),
    // Without git: the same format from GIGA_SOURCE_COMMIT(_DATE), else the bare version.
    fallback = env!("GIGA_VERSION_FALLBACK")
);

// The fallback's logic is in the build script; this runs its tests under `cargo test`.
#[cfg(test)]
#[path = "../../build/version.rs"]
mod build_version;

#[cfg(test)]
mod tests {
    use super::{EASYTIER_VERSION, build_version::fallback_version};

    // A git build and the fallback give the same string for the same commit and date.
    #[test]
    fn a_git_build_has_the_build_version_fallback_format() {
        let pkg = env!("CARGO_PKG_VERSION");
        if EASYTIER_VERSION == env!("GIGA_VERSION_FALLBACK") {
            return; // Built without git: the fallback is the version.
        }
        let (commit, date) = EASYTIER_VERSION
            .strip_prefix(pkg)
            .and_then(|rest| rest.strip_prefix('-'))
            .and_then(|rest| rest.rsplit_once('-'))
            .unwrap_or_else(|| panic!("unexpected git build version {EASYTIER_VERSION}"));
        assert_eq!(
            fallback_version(pkg, Some(commit), Some(date)),
            EASYTIER_VERSION
        );
    }
}
