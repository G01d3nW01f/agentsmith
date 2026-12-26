
use colored::Colorize;

pub fn info(message: &str) {
    println!("{} {}", "[*]".blue().bold(), message);
}

pub fn success(message: &str) {
    println!("{} {}", "[+]".green().bold(), message);
}

pub fn error(message: &str) {
    eprintln!("{} {}", "[-]".red().bold(), message);
}

