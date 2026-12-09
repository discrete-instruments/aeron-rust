use std::path::PathBuf;
use std::process;

use aeron_ats::IdentityPrivateKey;
use aeron_common::ats::AtsSecurityMode;

fn usage() -> &'static str {
    "\
Usage: aeron-ats-keygen [--algorithm ml-dsa-87|rsa-4096|rsa-2048] [--mode hybrid|cnsa2|classical] --out-dir <dir> [--name <prefix>]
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
            other => {
                eprintln!("unknown argument '{other}'\n{}", usage());
                process::exit(1);
            }
        }
        i += 1;
    }

    let out_dir = out_dir.unwrap_or_else(|| PathBuf::from("."));
    if let Err(e) = std::fs::create_dir_all(&out_dir) {
        eprintln!("failed creating {}: {e}", out_dir.display());
        process::exit(1);
    }

    let parsed_mode: AtsSecurityMode = mode.parse().unwrap_or_else(|e| {
        eprintln!("{e}");
        process::exit(1);
    });

    let priv_key = match algorithm.to_ascii_lowercase().as_str() {
        "ml-dsa-87" => IdentityPrivateKey::generate_ml_dsa_87(),
        "rsa-4096" => IdentityPrivateKey::generate_rsa(4096).unwrap_or_else(|e| {
            eprintln!("{e}");
            process::exit(1);
        }),
        "rsa-2048" => IdentityPrivateKey::generate_rsa(2048).unwrap_or_else(|e| {
            eprintln!("{e}");
            process::exit(1);
        }),
        other => {
            eprintln!("unsupported algorithm '{other}' (expected ml-dsa-87, rsa-4096, or rsa-2048)");
            process::exit(1);
        }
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

    let priv_file = format!("{name}-private-key.pem");
    let pub_file = format!("{name}-public-key.pem");
    let conf_file = format!("{name}-ats.conf");

    let priv_path = out_dir.join(&priv_file);
    #[cfg(unix)]
    let write_priv_res: std::io::Result<()> = (|| {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&priv_path)?;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        f.write_all(priv_pem.as_bytes())
    })();
    #[cfg(not(unix))]
    let write_priv_res = std::fs::write(&priv_path, priv_pem.as_bytes());
    if let Err(e) = write_priv_res {
        eprintln!("failed writing private key: {e}");
        process::exit(1);
    }
    if let Err(e) = std::fs::write(out_dir.join(&pub_file), pub_pem.as_bytes()) {
        eprintln!("failed writing public key: {e}");
        process::exit(1);
    }
    let conf_body = format!(
        "ats.mode={parsed_mode}\nprivate.key.file={priv_file}\npublic.key.file={pub_file}\n"
    );
    if let Err(e) = std::fs::write(out_dir.join(&conf_file), conf_body) {
        eprintln!("failed writing config file: {e}");
        process::exit(1);
    }

    println!(
        "Generated {algorithm} identity ({}) in {}",
        conf_file,
        out_dir.display()
    );
}
