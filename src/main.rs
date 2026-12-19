use clap::Parser;

#[derive(Parser, Debug)]
enum Cli {
    Serve,
    Keygen,
    Seal,
}

fn main() {
    let cli = Cli::parse();
    println!("{:?}", cli);
}
