pub fn handle_common_flags(args: &[String], tool_name: &str, print_usage: fn()) -> bool {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print_usage();
        return true;
    }
    if args.iter().any(|a| a == "-v" || a == "--version") {
        println!("{tool_name} {}", env!("CARGO_PKG_VERSION"));
        return true;
    }
    false
}

pub fn parse_flag_val<'a, T>(
    args: &'a [String],
    idx: usize,
    tool_name: &str,
    flag: &str,
    parse: impl FnOnce(&'a str) -> Result<T, String>,
) -> T {
    let Some(raw) = args.get(idx + 1) else {
        eprintln!("{tool_name}: missing value for {flag}");
        std::process::exit(2);
    };
    match parse(raw) {
        Ok(v) => v,
        Err(msg) => {
            eprintln!("{tool_name}: invalid value '{raw}' for {flag}: {msg}");
            std::process::exit(2);
        }
    }
}
