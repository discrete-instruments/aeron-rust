use std::path::PathBuf;
use std::process;

use aeron_ats::{AtsConfig, IdentityPrivateKey};
use aeron_common::ats::AtsSecurityMode;

fn usage() -> &'static str {
    "\
Usage: aeron-ats-keygen [--algorithm ml-dsa-87|rsa-4096|rsa-2048] [--mode hybrid|cnsa2|classical] --out-dir <dir> [--name <prefix>] [--force]
"
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        print!("{}", usage());
        return;
    }

    let mut algorithm = String::from("ml-dsa-87");
    let mut mode = String::from("hybrid");
    let mut out_dir: Option<PathBuf> = None;
    let mut name = String::from("driver");
    let mut force = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--algorithm" => {
                i += 1;
                algorithm = args.get(i).cloned().unwrap_or_else(|| {
                    eprintln!("--algorithm requires a value");
                    process::exit(1);
                });
            }
            "--mode" => {
                i += 1;
                mode = args.get(i).cloned().unwrap_or_else(|| {
                    eprintln!("--mode requires a value");
                    process::exit(1);
                });
            }
            "--out-dir" => {
                i += 1;
                out_dir = Some(PathBuf::from(args.get(i).unwrap_or_else(|| {
                    eprintln!("--out-dir requires a path");
                    process::exit(1);
                })));
            }
            "--name" => {
                i += 1;
                name = args.get(i).cloned().unwrap_or_else(|| {
                    eprintln!("--name requires a value");
                    process::exit(1);
                });
            }
            "--force" => {
                force = true;
            }
            other => {
                eprintln!("unknown argument '{other}'\n{}", usage());
                process::exit(1);
            }
        }
        i += 1;
    }

    let parsed_mode: AtsSecurityMode = mode.parse().unwrap_or_else(|e| {
        eprintln!("{e}");
        process::exit(1);
    });

    enum AlgKind {
        MlDsa87,
        Rsa4096,
        Rsa2048,
    }
    let alg_kind = match algorithm.to_ascii_lowercase().as_str() {
        "ml-dsa-87" => AlgKind::MlDsa87,
        "rsa-4096" => AlgKind::Rsa4096,
        "rsa-2048" => AlgKind::Rsa2048,
        other => {
            eprintln!("unsupported algorithm '{other}' (expected ml-dsa-87, rsa-4096, or rsa-2048)");
            process::exit(1);
        }
    };
    let is_pqc = matches!(alg_kind, AlgKind::MlDsa87);
    if let Err(e) = AtsConfig::validate_algorithm_policy(parsed_mode, is_pqc) {
        eprintln!("{e}");
        process::exit(1);
    }

    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\', '\0']) {
        eprintln!("invalid --name '{name}' (must be a non-empty file prefix without path separators)");
        process::exit(1);
    }

    let out_dir = out_dir.unwrap_or_else(|| {
        eprintln!("--out-dir is required\n{}", usage());
        process::exit(1);
    });
    if let Err(e) = std::fs::create_dir_all(&out_dir) {
        eprintln!("failed creating {}: {e}", out_dir.display());
        process::exit(1);
    }

    let priv_file = format!("{name}-private-key.pem");
    let pub_file = format!("{name}-public-key.pem");
    let conf_file = format!("{name}-ats.conf");

    let priv_path = out_dir.join(&priv_file);
    let pub_path = out_dir.join(&pub_file);
    let conf_path = out_dir.join(&conf_file);

    if !force {
        for p in [&priv_path, &pub_path, &conf_path] {
            if std::fs::symlink_metadata(p).is_ok() {
                eprintln!(
                    "refusing to overwrite existing output {} (pass --force to overwrite)",
                    p.display()
                );
                process::exit(1);
            }
        }
    }

    let priv_key = match alg_kind {
        AlgKind::MlDsa87 => IdentityPrivateKey::generate_ml_dsa_87(),
        AlgKind::Rsa4096 => IdentityPrivateKey::generate_rsa(4096).unwrap_or_else(|e| {
            eprintln!("{e}");
            process::exit(1);
        }),
        AlgKind::Rsa2048 => IdentityPrivateKey::generate_rsa(2048).unwrap_or_else(|e| {
            eprintln!("{e}");
            process::exit(1);
        }),
    };

    let pub_key = priv_key.public_key();
    let priv_pem = priv_key.to_pem().unwrap_or_else(|e| {
        eprintln!("{e}");
        process::exit(1);
    });
    let pub_pem = pub_key.to_pem().unwrap_or_else(|e| {
        eprintln!("{e}");
        process::exit(1);
    });

    if let Err(e) = write_output_file(&priv_path, priv_pem.as_bytes(), 0o600, force) {
        eprintln!("failed writing private key: {e}");
        process::exit(1);
    }
    if let Err(e) = write_output_file(&pub_path, pub_pem.as_bytes(), 0o644, force) {
        eprintln!("failed writing public key: {e}");
        process::exit(1);
    }
    let conf_body = format!(
        "ats.mode={parsed_mode}\nprivate.key.file={priv_file}\npublic.key.file={pub_file}\n"
    );
    if let Err(e) = write_output_file(&conf_path, conf_body.as_bytes(), 0o644, force) {
        eprintln!("failed writing config file: {e}");
        process::exit(1);
    }

    println!(
        "Generated {algorithm} identity ({}) in {}",
        conf_file,
        out_dir.display()
    );
}

fn write_output_file(
    path: &std::path::Path,
    bytes: &[u8],
    #[cfg_attr(not(unix), allow(unused_variables))] mode: u32,
    force: bool,
) -> std::io::Result<()> {
    use std::io::Write;
    if force {
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        opts.mode(mode).custom_flags(libc::O_NOFOLLOW);
        let mut f = opts.open(path)?;
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        f.write_all(bytes)
    }
    #[cfg(not(unix))]
    {
        let mut f = opts.open(path)?;
        f.write_all(bytes)
    }
}
