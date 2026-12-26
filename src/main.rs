fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args
        .iter()
        .any(|arg| arg.as_str() == "-version" || arg.as_str() == "--version")
    {
        println!("breacher {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    eprintln!("breacher: expected a command, try breacher list, breacher run or breacher catch");
    std::process::exit(2);
}
