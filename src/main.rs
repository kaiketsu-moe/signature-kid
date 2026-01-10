mod pe;
mod registry;
mod steal;

use std::env;
use std::process;

fn main() {
    let args: Vec<String> = env::args().collect();

    if args.len() != 3 {
        eprintln!("Usage: {} <signed_src> <target>", args[0]);
        process::exit(1);
    }

    // In C++ main, argv[0] is program name. args[0] is usually program name.
    // So argc=3 means [prog, src, dst]. Same in Rust.

    let src = &args[1];
    let dst = &args[2];

    // C++ main calls hook_registry() but ignores the return value.
    if let Err(e) = registry::hook_registry() {
        eprintln!("Warning: Failed to hook registry: {}", e);
    }

    match steal::steal(src, dst) {
        Ok(true) => {
            println!(
                "Certificate successfully copied from \"{}\" to \"{}\"",
                src, dst
            );
            process::exit(0);
        }
        Ok(false) => {
            eprintln!(
                "Failed to steal certificate from \"{}\" to \"{}\"",
                src, dst
            );
            process::exit(1);
        }
        Err(e) => {
            eprintln!("Error: {}", e);
            process::exit(1);
        }
    }
}
