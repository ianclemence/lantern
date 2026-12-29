

use anyhow::{bail, Context, Result};
use lantern_release::{
    parse_checksums, parse_trusted_keys, sha256_file, verify_checksum, verify_detached,
};
use std::io::Write;
use std::path::{Path, PathBuf};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (cmd, rest) = args
        .split_first()
        .map(|(c, r)| (c.as_str(), r))
        .unwrap_or(("", &[][..]));
    let result = match cmd {
        "keygen" => keygen(rest),
        "sbom" => sbom(rest),
        "checksums" => checksums(rest),
        "sign" => sign(rest),
        "verify" => verify(rest),
        _ => {
            eprintln!(
                "usage: lantern-release keygen|sbom|checksums|sign|verify ... (see the package comment)"
            );
            std::process::exit(2);
        }
    };
    if let Err(e) = result {
        eprintln!("lantern-release: {e:#}");
        std::process::exit(1);
    }
}

fn sbom(args: &[String]) -> Result<()> {
    if args.len() != 2 {
        bail!("sbom needs two arguments: <out.json> <Cargo.lock>");
    }
    let lock = std::fs::read_to_string(&args[1]).with_context(|| format!("reading {}", args[1]))?;
    let json = lantern_release::sbom_json(&lock);
    std::fs::write(&args[0], json).with_context(|| format!("writing {}", args[0]))?;
    Ok(())
}

fn keygen(args: &[String]) -> Result<()> {
    if args.len() != 1 {
        bail!("keygen needs one argument: the file to write the private key to");
    }
    let path = Path::new(&args[0]);
    if path.exists() {
        bail!(
            "{} already exists; refusing to overwrite a signing key",
            path.display()
        );
    }
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        set_mode(dir, 0o700)?;
    }

    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed)
        .map_err(|e| anyhow::anyhow!("no source of randomness on this machine: {e}"))?;
    let key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    writeln!(f, "{}", hex::encode(key.to_bytes()))?;
    f.sync_all()
        .with_context(|| format!("writing {}", path.display()))?;
    set_mode(path, 0o600)?;

    println!("{}", hex::encode(key.verifying_key().to_bytes()));
    Ok(())
}

fn checksums(args: &[String]) -> Result<()> {
    if args.len() < 2 {
        bail!("checksums needs an output file and at least one input file");
    }
    let out = Path::new(&args[0]);
    let mut lines = Vec::with_capacity(args.len() - 1);
    for p in &args[1..] {
        let path = Path::new(p);
        let sum = hex::encode(sha256_file(path)?);
        lines.push(format!("{sum}  {}", file_name(path)));
    }
    lines.sort();
    write_0644(out, &format!("{}\n", lines.join("\n")))
}

fn sign(args: &[String]) -> Result<()> {
    if args.len() != 2 {
        bail!("sign needs a private key file and the checksum file to sign");
    }
    let key = load_key(Path::new(&args[0]))?;
    let list = Path::new(&args[1]);
    let digest = sha256_file(list)?;
    let sig = ed25519_dalek::Signer::sign(&key, &digest);
    write_0644(
        &PathBuf::from(format!("{}.sig", args[1])),
        &format!("{}\n", hex::encode(sig.to_bytes())),
    )
}

fn verify(args: &[String]) -> Result<()> {
    if args.len() < 3 {
        bail!("verify needs a checksums file, a public key and at least one file");
    }
    let list = Path::new(&args[0]);
    let keys = parse_trusted_keys(&args[1])?;
    if keys.is_empty() {
        bail!("no public key given to verify against");
    }

    let sig = std::fs::read_to_string(format!("{}.sig", list.display()))
        .with_context(|| format!("{}: no signature file", file_name(list)))?;
    let digest = sha256_file(list)?;
    verify_detached(&digest, &sig, &keys)
        .with_context(|| format!("{}: bad signature", file_name(list)))?;
    println!("ok  {} (signature)", file_name(list));

    let text =
        std::fs::read_to_string(list).with_context(|| format!("reading {}", list.display()))?;
    let table = parse_checksums(&text)?;
    for p in &args[2..] {
        let path = Path::new(p);
        let name = file_name(path);
        verify_checksum(path, table.get(&name).map(String::as_str))
            .with_context(|| name.clone())?;
        println!("ok  {name}");
    }
    Ok(())
}

fn load_key(path: &Path) -> Result<ed25519_dalek::SigningKey> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .with_context(|| format!("reading {}", path.display()))?
            .permissions()
            .mode()
            & 0o777;
        if mode & 0o077 != 0 {
            bail!(
                "{} is readable by others (mode {mode:o}); chmod 600 it",
                path.display()
            );
        }
    }
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let raw = hex::decode(text.trim())
        .map_err(|_| anyhow::anyhow!("{} is not a lantern-release signing key", path.display()))?;
    let seed: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("{} is not a lantern-release signing key", path.display()))?;
    Ok(ed25519_dalek::SigningKey::from_bytes(&seed))
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("setting mode {mode:o} on {}", path.display()))
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> Result<()> {
    Ok(())
}

fn write_0644(path: &Path, contents: &str) -> Result<()> {
    std::fs::write(path, contents).with_context(|| format!("writing {}", path.display()))?;
    set_mode(path, 0o644)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lantern_release::CHECKSUMS_ASSET;

    fn workdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "lantern-release-cli-{}-{}",
            std::process::id(),
            tag
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn keygen_writes_a_private_key_that_never_gets_overwritten() {
        let dir = workdir("keygen");
        let key = dir.join("release.key");
        keygen(&[key.display().to_string()]).unwrap();
        assert!(
            keygen(&[key.display().to_string()]).is_err(),
            "refuses to clobber a key"
        );
        let text = std::fs::read_to_string(&key).unwrap();
        assert_eq!(text.trim().len(), 64, "a seed is 32 bytes of hex");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&key).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        
        let list = dir.join(CHECKSUMS_ASSET);
        let bin = dir.join("lantern");
        std::fs::write(&bin, b"binary").unwrap();
        checksums(&[list.display().to_string(), bin.display().to_string()]).unwrap();
        sign(&[key.display().to_string(), list.display().to_string()]).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sign_then_verify_round_trips_and_tampering_is_caught() {
        let dir = workdir("roundtrip");
        let key = dir.join("release.key");
        let list = dir.join(CHECKSUMS_ASSET);
        let a = dir.join("lantern-aarch64");
        let b = dir.join("lantern-x86_64");
        std::fs::write(&a, b"binary a").unwrap();
        std::fs::write(&b, b"binary b").unwrap();

        keygen(&[key.display().to_string()]).unwrap();
        let pub_hex = hex::encode(load_key(&key).unwrap().verifying_key().to_bytes());

        checksums(&[
            list.display().to_string(),
            a.display().to_string(),
            b.display().to_string(),
        ])
        .unwrap();
        sign(&[key.display().to_string(), list.display().to_string()]).unwrap();
        verify(&[
            list.display().to_string(),
            pub_hex.clone(),
            a.display().to_string(),
            b.display().to_string(),
        ])
        .expect("a freshly signed release verifies");

        std::fs::write(&b, b"binary bb").unwrap();
        assert!(
            verify(&[
                list.display().to_string(),
                pub_hex,
                a.display().to_string(),
                b.display().to_string()
            ])
            .is_err(),
            "a changed binary must not verify"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
