use colored::Colorize;

pub fn show() {
    let banner = r#"
▄▀█ █▀▀ █▀▀ █▄░█ ▀█▀   █▀ █▀▄▀█ █ ▀█▀ █░█
█▀█ █▄█ ██▄ █░▀█ ░█░   ▄█ █░▀░█ █ ░█░ █▀█
        "#;

    println!("{}", banner.cyan().bold());
    println!("{}", "DNS-driven Researcher ".dimmed());
    println!();
}
