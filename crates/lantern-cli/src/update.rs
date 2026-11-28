//! `lantern update` - deploy a published release over this install.
//!
//! The release channel is the only thing that may replace the running binary,
//! and it fails closed at every step:
//!
//! 1. Resolve the latest GitHub release (`LANTERN_VERSION` pins a tag).
//! 2. If the release carries a prebuilt binary for this platform, download it
//!    and verify it: `checksums.txt` must carry a signature that checks out
//!    under a key this binary already trusts, and the binary must hash to the
//!    checksum that signed list gives it. A release that fails either is
//!    refused - it is never replaced by a source build, because that would let
//!    a tampered release choose the weaker path.
//! 3. Only then swap it in, keeping the previous binary as `lantern.prev` so a
//!    release that does not run can be put back.
//! 4. If the release carries no binary for this platform, fetch the release
//!    tag into a throwaway checkout and build it there. The build lands in a
//!    temp directory that is removed afterwards, so it never leaves a
//!    `target/` behind on a device where the disk budget is the design.
//!
//! Everything is staged while the current binary keeps running; only the swap
//! touches the installed file.

use anyhow::{bail, Context, Result};
use lantern_release::{
    parse_checksums, parse_trusted_keys, verify_checksum, verify_detached, CHECKSUMS_ASSET,
    SIGNATURE_ASSET,
};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Public keys, hex, that sign lantern releases.
///
/// The private half lives with whoever cuts releases (`lantern-release
/// keygen`). More than one may be listed, comma separated, so the key can be
/// rotated: ship a release signed by the old key that also trusts the new one,
/// then switch this constant over.
pub const EMBEDDED_RELEASE_KEYS: &str =
    "9deadc1faf014370c893a89ac7d0e8d9e59cdfd349b4870b5daa0bd1d9510846";

/// The release repository.
const DEFAULT_REPO: &str = "ianclemence/lantern";
/// The binary this build produces.
const BINARY: &str = "lantern";
/// API and download timeout: a stalled mirror must not hang the CLI.
const TIMEOUT_SECS: u64 = 120;
/// Free space required before staging a release.
const STAGING_RESERVE: u64 = 64 * 1024 * 1024;
/// Refuse a single download larger than this; a release binary is ~10 MB and
/// a checksum list is a few hundred bytes.
const MAX_BINARY: u64 = 512 * 1024 * 1024;
const MAX_LIST: u64 = 1 << 20;

/// Flags of `lantern update`.
#[derive(Debug, Default, Clone)]
pub struct Args {
    /// Only report the installed and available versions.
    pub check: bool,
    /// Show what would be installed without touching the installed binary.
    pub dry_run: bool,
    /// Install even when the installed version is not older.
    pub force: bool,
    /// Deploy a specific tag (e.g. `v0.1.7`) instead of the latest release.
    pub version: Option<String>,
    /// Print the changelog entries this binary was built with and exit.
    pub notes: bool,
}

#[derive(Debug, Deserialize)]
struct Release {
    tag_name: String,
    body: String,
    assets: Vec<Asset>,
}

#[derive(Debug, Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
}

/// Where the installed binary lives, and therefore what an update must
/// replace. No services are involved, so this is only about the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// `~/.local/bin`, owned by the invoking user. No root required.
    User,
    /// `/usr/local/bin`; replaced through `sudo` when it is not writable.
    System,
}

impl std::fmt::Display for Scope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Scope::User => write!(f, "user"),
            Scope::System => write!(f, "system"),
        }
    }
}

/// The resolved install layout.
#[derive(Debug, Clone)]
struct Layout {
    scope: Scope,
    bin_dir: PathBuf,
}

impl Layout {
    fn target(&self) -> PathBuf {
        self.bin_dir.join(BINARY)
    }

    /// An update needs root only when the directory itself is not writable by
    /// the invoking user - replacing a file takes a rename, and a rename
    /// needs write permission on the directory, not on the file.
    fn needs_root(&self) -> bool {
        !dir_writable(&self.bin_dir)
    }
}

/// Can this process create a file in `dir`? The only reliable answer is to
/// try: permission bits, ownership and read-only mounts all disagree.
fn dir_writable(dir: &Path) -> bool {
    if !dir.is_dir() {
        return match dir.parent() {
            Some(p) => dir_writable(p),
            None => false,
        };
    }
    let probe = dir.join(format!(".lantern-write-probe-{}", std::process::id()));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(f) => {
            drop(f);
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// An environment override, trimmed and with whitespace treated as unset.
fn env_or(key: &str, default: &str) -> String {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| default.to_string())
}

fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
}

fn user_bin_dir() -> PathBuf {
    let override_dir = env_or("LANTERN_USER_BIN_DIR", "");
    if override_dir.is_empty() {
        home_dir().join(".local").join("bin")
    } else {
        PathBuf::from(override_dir)
    }
}

fn system_bin_dir() -> PathBuf {
    PathBuf::from(env_or("LANTERN_SYSTEM_BIN_DIR", "/usr/local/bin"))
}

/// Decide where an update must land.
///
/// What is actually running wins: a binary in the system bin dir is a system
/// install, a binary in the user bin dir is a user install. A development
/// build (`target/release/lantern`) updates whichever layout the machine
/// already has, and defaults to the unprivileged one on a fresh machine - a
/// stray copy in `~/.local/bin` must not outvote a real system install.
fn decide_scope(exe: &Path, user_bin: &Path, sys_bin: &Path) -> Scope {
    let exe_dir = exe.parent().unwrap_or_else(|| Path::new(""));
    if same_dir(exe_dir, sys_bin) {
        Scope::System
    } else if same_dir(exe_dir, user_bin) {
        Scope::User
    } else if sys_bin.join(BINARY).exists() {
        Scope::System
    } else {
        Scope::User
    }
}

fn same_dir(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

fn detect_layout() -> Layout {
    let user_bin = user_bin_dir();
    let sys_bin = system_bin_dir();
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from(BINARY));
    let scope = decide_scope(&exe, &user_bin, &sys_bin);
    Layout {
        scope,
        bin_dir: if scope == Scope::System {
            sys_bin
        } else {
            user_bin
        },
    }
}

/// Asset name for this platform: `lantern-v0.1.7-aarch64-linux-gnu`.
fn asset_name(tag: &str) -> String {
    format!("{BINARY}-{tag}-{}-linux-gnu", std::env::consts::ARCH)
}

/// The Rust target triple this build uses, so the source fallback builds the
/// same thing.
fn target_triple() -> String {
    format!("{}-unknown-linux-gnu", std::env::consts::ARCH)
}

fn trusted_keys() -> Result<Vec<ed25519_dalek::VerifyingKey>> {
    let mut spec = EMBEDDED_RELEASE_KEYS.to_string();
    let extra = env_or("LANTERN_RELEASE_PUBKEY", "");
    if !extra.is_empty() {
        spec.push(',');
        spec.push_str(&extra);
    }
    parse_trusted_keys(&spec)
}

fn api_base() -> String {
    env_or("LANTERN_RELEASE_API", "https://api.github.com")
        .trim_end_matches('/')
        .to_string()
}

fn repo_slug() -> String {
    env_or("LANTERN_RELEASE_REPO", DEFAULT_REPO)
}

fn offline() -> bool {
    !env_or("LANTERN_OFFLINE", "").is_empty()
}

fn client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(TIMEOUT_SECS))
        .user_agent(format!("{BINARY}/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .context("building the HTTP client")
}

/// Resolve the release to deploy: the pinned `LANTERN_VERSION` tag, or the
/// latest published one.
async fn resolve_release(http: &reqwest::Client, pinned: Option<&str>) -> Result<Release> {
    if offline() {
        bail!("LANTERN_OFFLINE is set; the release channel is not being consulted");
    }
    let repo = repo_slug();
    let url = match pinned {
        Some(tag) => format!("{}/repos/{repo}/releases/tags/{tag}", api_base()),
        None => format!("{}/repos/{repo}/releases/latest", api_base()),
    };
    let resp = http
        .get(&url)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .send()
        .await
        .with_context(|| format!("reaching the release channel at {url}"))?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        let head: String = body.trim().chars().take(200).collect();
        bail!("release channel returned {status} for {url}: {head}");
    }
    resp.json::<Release>()
        .await
        .with_context(|| format!("parsing the release at {url}"))
}

/// Download `url` to `dst`, refusing anything larger than `max_bytes`.
async fn download(http: &reqwest::Client, url: &str, dst: &Path, max_bytes: u64) -> Result<()> {
    let resp = http
        .get(url)
        .send()
        .await
        .with_context(|| format!("downloading {url}"))?;
    let status = resp.status();
    if !status.is_success() {
        bail!("download of {} failed: {status}", dst.display());
    }
    if let Some(len) = resp.content_length() {
        if len > max_bytes {
            bail!(
                "{} declares {len} bytes, over the {max_bytes} byte limit",
                dst.display()
            );
        }
    }
    let bytes = resp
        .bytes()
        .await
        .with_context(|| format!("reading the body of {url}"))?;
    if bytes.len() as u64 > max_bytes {
        bail!("{} is over the {max_bytes} byte limit", dst.display());
    }
    std::fs::write(dst, &bytes).with_context(|| format!("writing {}", dst.display()))
}

/// Free space must comfortably cover what is about to be staged.
fn ensure_disk_space(dir: &Path, need: u64) -> Result<()> {
    let st = lantern_core::budget::FsStat::for_path(dir)
        .with_context(|| format!("measuring free space on {}", dir.display()))?;
    if st.free_bytes < need {
        bail!(
            "staging this release needs {:.2} GB but only {:.2} GB is free",
            need as f64 / 1e9,
            st.free_bytes as f64 / 1e9
        );
    }
    Ok(())
}

/// Verify a downloaded checksum list: signature first (it authenticates the
/// list), then let the list bind the files.
fn verify_list(list_bytes: &[u8], sig_hex: &str) -> Result<BTreeMap<String, String>> {
    let keys = trusted_keys()?;
    if keys.is_empty() {
        bail!("this build trusts no release key; refusing to install anything");
    }
    let digest = lantern_release::sha256_bytes(list_bytes);
    verify_detached(&digest, sig_hex, &keys)
        .context("the signature on the checksum list does not verify")?;
    let text = std::str::from_utf8(list_bytes).context("the checksum list is not UTF-8")?;
    parse_checksums(text)
}

/// The version a binary reports, from `<bin> --version` output such as
/// `lantern 0.1.7` (clap prints `<name> <version>`).
fn reported_version(output: &str) -> Option<String> {
    let mut words = output.split_whitespace();
    match (words.next(), words.next()) {
        (Some(name), Some(version)) if name.eq_ignore_ascii_case(BINARY) => {
            Some(version.to_string())
        }
        (Some(version), None) if version.contains('.') => Some(version.to_string()),
        _ => None,
    }
}

/// Compare releases (`v0.1.7` or `0.1.7`) for "is `a` newer than `b`".
/// Components that are absent or unreadable count as 0, so an odd tag is
/// offered as older rather than blocking an update.
fn is_newer(a: &str, b: &str) -> bool {
    fn parts(v: &str) -> Vec<u64> {
        v.trim()
            .trim_start_matches('v')
            .split(['.', '-', '_'])
            .map(|p| {
                p.chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect::<String>()
            })
            .map(|p| p.parse::<u64>().unwrap_or(0))
            .collect()
    }
    let (a, b) = (parts(a), parts(b));
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (
            a.get(i).copied().unwrap_or(0),
            b.get(i).copied().unwrap_or(0),
        );
        if x != y {
            return x > y;
        }
    }
    false
}

/// Run a binary's `--version` and return what it says.
fn binary_version(path: &Path) -> Result<String> {
    let out = std::process::Command::new(path)
        .arg("--version")
        .output()
        .with_context(|| format!("running {} --version", path.display()))?;
    if !out.status.success() {
        bail!(
            "{} --version exited {}: {}",
            path.display(),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    reported_version(&String::from_utf8_lossy(&out.stdout))
        .with_context(|| format!("{} printed no version", path.display()))
}

fn version_matches_tag(reported: &str, tag: &str) -> bool {
    reported.trim().trim_start_matches('v') == tag.trim().trim_start_matches('v')
}

/// Replace `target` by writing beside it and renaming. The copy-to-`.new`-
/// then-`rename` dance is what keeps `lantern update` from hitting "Text file
/// busy" on the binary it is running from.
fn atomic_install(src: &Path, target: &Path) -> Result<()> {
    let tmp = target.with_extension("new");
    std::fs::copy(src, &tmp).with_context(|| format!("writing {}", tmp.display()))?;
    set_executable(&tmp)?;
    std::fs::rename(&tmp, target).with_context(|| format!("replacing {}", target.display()))
}

#[cfg(unix)]
fn set_executable(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
        .with_context(|| format!("marking {} executable", path.display()))
}

#[cfg(not(unix))]
fn set_executable(_path: &Path) -> Result<()> {
    Ok(())
}

/// Copy the current binary aside so it can be put back.
fn keep_previous(target: &Path) -> Option<PathBuf> {
    if !target.exists() {
        return None;
    }
    let prev = target.with_extension("prev");
    std::fs::copy(target, &prev).ok()?;
    let _ = set_executable(&prev);
    Some(prev)
}

fn restore_previous(prev: &Path, target: &Path) {
    if atomic_install(prev, target).is_ok() {
        println!("  Put the previous release back at {}", target.display());
    } else {
        eprintln!(
            "  Could not restore {}; the previous binary is at {}",
            target.display(),
            prev.display()
        );
    }
}

/// Install `src` at `target`, escalating only when the directory needs it.
fn install(src: &Path, target: &Path, needs_root: bool) -> Result<()> {
    if needs_root {
        let status = std::process::Command::new("sudo")
            .args(["install", "-m", "0755"])
            .arg(src)
            .arg(target)
            .status()
            .context("running sudo install (this is a system install and needs root)")?;
        if !status.success() {
            bail!("sudo install failed with {status}");
        }
        return Ok(());
    }
    if let Some(dir) = target.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    atomic_install(src, target)
}

fn which(tool: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(tool))
        .find(|p| p.is_file())
}

/// Build the release tag from source, for a platform the release carries no
/// binary for. The build happens in a temp checkout, so the owner's working
/// tree is never touched and no `target/` survives the update.
async fn stage_source(tag: &str, staging: &Path) -> Result<PathBuf> {
    for tool in ["git", "cargo"] {
        if which(tool).is_none() {
            bail!(
                "this release has no prebuilt binary for {}/{}, and building {tag} from source needs {tool} on this machine",
                std::env::consts::OS,
                std::env::consts::ARCH
            );
        }
    }
    let src = staging.join("src");
    let source = env_or(
        "LANTERN_SOURCE_URL",
        &format!("https://github.com/{}.git", repo_slug()),
    );
    println!("  No prebuilt binary for this platform; building {tag} from source.");
    println!("  Fetching {tag}...");
    let status = std::process::Command::new("git")
        .args(["clone", "--quiet", "--depth", "1", "--branch", tag])
        .arg(&source)
        .arg(&src)
        .status()
        .with_context(|| format!("fetching the {tag} tag from {source}"))?;
    if !status.success() {
        bail!("fetching the {tag} tag failed");
    }
    let described = std::process::Command::new("git")
        .arg("-C")
        .arg(&src)
        .args(["describe", "--tags", "--exact-match"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    if described != tag {
        bail!("the fetched source is not the {tag} tag (it describes as {described:?})");
    }

    println!("  Building (this takes a few minutes on a small machine)...");
    let status = std::process::Command::new(env_or("CARGO", "cargo"))
        .args(["build", "--release", "--bin", BINARY, "--target"])
        .arg(target_triple())
        .current_dir(&src)
        .status()
        .context("running cargo build")?;
    if !status.success() {
        bail!("building {tag} from source failed");
    }
    let built = src
        .join("target")
        .join(target_triple())
        .join("release")
        .join(BINARY);
    if !built.exists() {
        bail!("the build produced no binary at {}", built.display());
    }
    Ok(built)
}

/// The whole update: stage, confirm, swap, confirm again.
async fn deploy(release: Release, layout: &Layout, force: bool) -> Result<()> {
    let tag = release.tag_name.clone();
    let staging = std::env::temp_dir().join(format!("lantern-rel-{}", std::process::id()));
    std::fs::create_dir_all(&staging).with_context(|| format!("creating {}", staging.display()))?;
    let result = stage_and_install(&release, layout, force, &staging).await;
    // Nothing staged is wanted afterwards: the installed copy is the answer.
    let _ = std::fs::remove_dir_all(&staging);
    result.with_context(|| format!("updating to {tag}"))
}

async fn stage_and_install(
    release: &Release,
    layout: &Layout,
    force: bool,
    staging: &Path,
) -> Result<()> {
    let tag = release.tag_name.as_str();
    let http = client()?;
    let target = layout.target();
    let current = env!("CARGO_PKG_VERSION");

    // 1. stage while the current binary keeps running
    let staged = match release.assets.iter().find(|a| a.name == asset_name(tag)) {
        Some(asset) => stage_assets(&http, release, asset, staging).await?,
        None => stage_source(tag, staging).await?,
    };

    // 2. confirm the staged binary is what the tag says it is. The tag name
    //    is not signed; the binary is.
    let reported = match binary_version(&staged) {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::remove_file(&staged);
            bail!("could not run the staged binary to confirm its version: {e:#}");
        }
    };
    if !version_matches_tag(&reported, tag) {
        let _ = std::fs::remove_file(&staged);
        bail!("the release is tagged {tag} but its binary says it is {reported}; refusing to install it");
    }
    println!("  The staged binary reports {reported}.");
    if !force && !is_newer(tag, current) {
        println!("Already current.");
        return Ok(());
    }

    // 3. swap it in, keeping the previous binary
    let needs_root = layout.needs_root();
    println!(
        "  Installing {}{}{BINARY}",
        layout.bin_dir.display(),
        if needs_root { " (as root)" } else { "" }
    );
    let prev = keep_previous(&target);
    if let Err(e) = install(&staged, &target, needs_root) {
        if let Some(prev) = &prev {
            restore_previous(prev, &target);
        }
        return Err(e);
    }

    // 4. confirm what is now installed really runs
    match binary_version(&target) {
        Ok(got) if version_matches_tag(&got, tag) => {
            println!("  Installed {BINARY} {got} -> {}", target.display());
        }
        Ok(got) => {
            if let Some(prev) = &prev {
                restore_previous(prev, &target);
            }
            bail!("the installed binary reports {got}, expected {tag}; the update was rolled back");
        }
        Err(e) => {
            if let Some(prev) = &prev {
                restore_previous(prev, &target);
            }
            bail!("the installed binary does not run ({e:#}); the update was rolled back");
        }
    }

    println!("Update complete!");
    let notes = release.body.trim();
    if !notes.is_empty() {
        println!("\nWhat's new in {tag}:\n");
        for line in notes.lines().take(60) {
            println!("{line}");
        }
    }
    Ok(())
}

/// Download the release's own checksum list and signature, verify them, then
/// download the binary and check it against the list.
async fn stage_assets(
    http: &reqwest::Client,
    release: &Release,
    asset: &Asset,
    staging: &Path,
) -> Result<PathBuf> {
    let find = |name: &str| {
        release
            .assets
            .iter()
            .find(|a| a.name == name)
            .with_context(|| format!("the release is incomplete: it has no {name}"))
    };
    let list_asset = find(CHECKSUMS_ASSET)?;
    let sig_asset = find(SIGNATURE_ASSET)?;

    // The download, the verified copy and the swap all need room at once.
    ensure_disk_space(staging, STAGING_RESERVE)?;

    let list_path = staging.join(CHECKSUMS_ASSET);
    let sig_path = staging.join(SIGNATURE_ASSET);
    println!("  Downloading {CHECKSUMS_ASSET} and its signature...");
    download(http, &list_asset.browser_download_url, &list_path, MAX_LIST).await?;
    download(http, &sig_asset.browser_download_url, &sig_path, MAX_LIST).await?;

    println!("  Verifying the signature on {CHECKSUMS_ASSET}...");
    let list_bytes = std::fs::read(&list_path).context("reading the checksum list")?;
    let sig_hex = std::fs::read_to_string(&sig_path).context("reading the signature")?;
    let table = verify_list(&list_bytes, &sig_hex)?;

    let bin_path = staging.join(BINARY);
    println!("  Downloading {}...", asset.name);
    download(http, &asset.browser_download_url, &bin_path, MAX_BINARY).await?;
    verify_checksum(&bin_path, table.get(&asset.name).map(String::as_str))
        .with_context(|| format!("refusing to install {}", release.tag_name))?;
    println!("  Verified {}.", asset.name);
    set_executable(&bin_path)?;
    Ok(bin_path)
}

/// `lantern update` entry point.
/// The changelog embedded at build time, so `lantern update --notes` works
/// even when the checkout is gone.
pub const CHANGELOG: &str = include_str!("../../../CHANGELOG.md");

/// Verify that the running binary is byte-identical to the signed release
/// asset for its own version. Read-only: nothing is downloaded into place.
pub async fn verify_install() -> Result<()> {
    let current = env!("CARGO_PKG_VERSION");
    let tag = format!("v{current}");
    let http = client()?;
    let release = resolve_release(&http, Some(&tag))
        .await
        .with_context(|| format!("resolving release {tag}"))?;
    let staging = std::env::temp_dir().join(format!("lantern-verify-{}", std::process::id()));
    std::fs::create_dir_all(&staging)?;
    let result = verify_install_inner(&http, &release, &staging, current).await;
    let _ = std::fs::remove_dir_all(&staging);
    result
}

async fn verify_install_inner(
    http: &reqwest::Client,
    release: &Release,
    staging: &Path,
    current: &str,
) -> Result<()> {
    let find = |name: &str| {
        release
            .assets
            .iter()
            .find(|a| a.name == name)
            .with_context(|| format!("release {} has no {name}", release.tag_name))
    };
    let list = find(CHECKSUMS_ASSET)?;
    let sig = find(SIGNATURE_ASSET)?;
    let list_path = staging.join(CHECKSUMS_ASSET);
    let sig_path = staging.join(SIGNATURE_ASSET);
    download(http, &list.browser_download_url, &list_path, MAX_LIST).await?;
    download(http, &sig.browser_download_url, &sig_path, MAX_LIST).await?;
    let table = verify_list(
        &std::fs::read(&list_path)?,
        &std::fs::read_to_string(&sig_path)?,
    )?;

    let exe = std::env::current_exe().context("locating the running binary")?;
    let digest = hex::encode(lantern_release::sha256_file(&exe)?);
    let asset = asset_name(&release.tag_name);
    let expected = table
        .get(&asset)
        .with_context(|| format!("the signed list has no entry for {asset}"))?;
    if digest != *expected {
        bail!(
            "the running binary ({}) does not match the signed {asset}: {} != {}",
            exe.display(),
            digest,
            expected
        );
    }
    println!(
        "verified {BINARY} {current} against {} ({asset})",
        release.tag_name
    );
    println!("sha256 {digest}");
    println!("signature: checked under the key built into this binary");
    Ok(())
}

pub async fn run(args: Args) -> Result<()> {
    if args.notes {
        println!("{}", CHANGELOG.trim());
        return Ok(());
    }
    let current = env!("CARGO_PKG_VERSION").to_string();
    let layout = detect_layout();
    let http = client()?;

    let release = resolve_release(&http, args.version.as_deref())
        .await
        .context(
            "could not resolve a release; build from a checkout with `cargo build --release`",
        )?;
    let available = release.tag_name.clone();

    println!("Installed: v{current}");
    println!("Available: {available}");
    if args.check {
        return if is_newer(&available, current.as_str()) {
            println!("An update is available. Run `lantern update`.");
            Ok(())
        } else {
            println!("Already current.");
            Ok(())
        };
    }
    if !args.force && !is_newer(&available, current.as_str()) {
        println!("Already current.");
        return Ok(());
    }
    if args.dry_run {
        println!(
            "[dry-run] would download, verify and install into {} (scope: {})",
            layout.bin_dir.display(),
            layout.scope
        );
        return Ok(());
    }

    println!("Updating {BINARY}...");
    deploy(release, &layout, args.force).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn asset_names_carry_the_tag_and_platform() {
        assert_eq!(
            asset_name("v0.1.7"),
            format!("lantern-v0.1.7-{}-linux-gnu", std::env::consts::ARCH)
        );
    }

    #[test]
    fn newer_versions_win_and_equal_ones_do_not() {
        assert!(is_newer("v0.1.7", "0.1.6"));
        assert!(is_newer("0.1.10", "0.1.9"), "numeric, not lexicographic");
        assert!(!is_newer("v0.1.6", "v0.1.6"));
        assert!(!is_newer("0.1.5", "0.1.6"));
        assert!(is_newer("0.2.0", "0.1.99"));
    }

    #[test]
    fn the_running_install_decides_the_scope() {
        let user = Path::new("/home/op/.local/bin");
        let sys = Path::new("/usr/local/bin");
        // What is running wins.
        assert_eq!(
            decide_scope(Path::new("/usr/local/bin/lantern"), user, sys),
            Scope::System
        );
        assert_eq!(
            decide_scope(Path::new("/home/op/.local/bin/lantern"), user, sys),
            Scope::User
        );

        // A development build: update the layout this machine already has...
        let tmp = std::env::temp_dir();
        let exe = tmp.join("target/release/lantern");
        let ghost = tmp.join(format!("lantern-nosuch-{}", std::process::id()));
        assert_eq!(decide_scope(&exe, user, &ghost), Scope::User);

        let dir = std::env::temp_dir().join(format!("lantern-scope-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let sys_bin = dir.join("bin");
        std::fs::create_dir_all(&sys_bin).unwrap();
        std::fs::write(sys_bin.join("lantern"), b"x").unwrap();
        // ...and never let a user copy outvote a real system install.
        assert_eq!(decide_scope(&exe, user, &sys_bin), Scope::System);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn version_output_is_read_the_way_clap_prints_it() {
        assert_eq!(
            reported_version("lantern 0.1.7\n").as_deref(),
            Some("0.1.7")
        );
        assert_eq!(reported_version("0.1.7\n").as_deref(), Some("0.1.7"));
        assert_eq!(reported_version(""), None);
        assert_eq!(reported_version("something else\n"), None);
        assert!(version_matches_tag("0.1.7", "v0.1.7"));
        assert!(!version_matches_tag("0.1.6", "v0.1.7"));
    }

    #[test]
    fn only_a_signature_under_a_trusted_key_passes() {
        // A malformed signature is refused outright.
        let err = verify_list(b"deadbeef  lantern\n", "00").unwrap_err();
        assert!(format!("{err:#}").contains("signature"), "{err:#}");

        // A well-formed signature from a key this build does not trust is
        // refused too - that is the whole point of the embedded key.
        let key = SigningKey::from_bytes(&[5u8; 32]);
        let list = b"0000000000000000000000000000000000000000000000000000000000000000  lantern\n";
        let sig = hex::encode(key.sign(&lantern_release::sha256_bytes(list)).to_bytes());
        assert!(
            verify_list(list, &sig).is_err(),
            "an untrusted signer must be refused"
        );

        // Trusting it as an additional key (how rotation works) makes the
        // same list verify, and the list then binds the file it names.
        std::env::set_var(
            "LANTERN_RELEASE_PUBKEY",
            hex::encode(key.verifying_key().to_bytes()),
        );
        let table = verify_list(list, &sig).expect("the trusted signer verifies");
        let expected = "0".repeat(64);
        assert_eq!(
            table.get("lantern").map(String::as_str),
            Some(expected.as_str())
        );
        std::env::remove_var("LANTERN_RELEASE_PUBKEY");
    }

    #[test]
    fn install_is_atomic_and_keeps_the_previous_binary() {
        let dir = std::env::temp_dir().join(format!("lantern-install-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("lantern");
        let src = dir.join("staged");
        std::fs::write(&target, b"old").unwrap();
        std::fs::write(&src, b"new").unwrap();

        let prev = keep_previous(&target).expect("the previous binary is kept");
        install(&src, &target, false).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
        assert_eq!(std::fs::read(&prev).unwrap(), b"old");
        assert!(
            !target.with_extension("new").exists(),
            "the temp file is renamed away"
        );

        restore_previous(&prev, &target);
        assert_eq!(std::fs::read(&target).unwrap(), b"old");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn staging_needs_room_on_the_card() {
        let dir = std::env::temp_dir();
        let st = lantern_core::budget::FsStat::for_path(&dir).unwrap();
        assert!(ensure_disk_space(&dir, 0).is_ok());
        assert!(
            ensure_disk_space(&dir, u64::MAX).is_err(),
            "asking for more than the volume holds must be refused ({st:?})"
        );
    }
}
