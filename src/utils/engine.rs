
use anyhow::Result;

use crate::dns::{
    analysis,
    discovery,
    lookup,
    resolver,
};

use crate::utils::{
    output,
    time,
};

pub async fn run(domain: &str) -> Result<()> {
    output::info(&format!("Target: {}", domain));
    output::info(&format!("Scan started at: {}", time::now()));

    // DNS Resolver initialization
    output::info("Initializing DNS resolver...");

    let dns_resolver = resolver::create_resolver()
        .await
        .map_err(|err| {
            output::error(&format!(
                "DNS resolver initialization failed: {}",
                err
            ));
            err
        })?;

    output::success("DNS resolver initialized.");

    // DNS Enumeration
    output::info("Starting DNS enumeration...");

    let mut scan_result =
        lookup::enumerate(domain, &dns_resolver).await?;

    output::success(&format!(
        "DNS enumeration completed: {} records found.",
        scan_result.records.len()
    ));

    // Display DNS records
    for record in &scan_result.records {
        println!(
            "[+] {:<8} {:<30} {}",
            record.record_type,
            record.name,
            record.value
        );
    }

    // DNS Analysis
    println!();
    output::info("Starting DNS analysis...");

    analysis::analyze(&mut scan_result, &dns_resolver).await?;

    output::success("DNS analysis completed.");

    // Display Findings
    println!();
    output::info("DNS Analysis Results:");

    if scan_result.findings.is_empty() {
        output::success("No findings detected.");
    } else {
        for finding in &scan_result.findings {
            println!(
                "\n[!] [{:?}] {}",
                finding.severity,
                finding.title
            );

            println!("    ID: {}", finding.id);
            println!("    Description: {}", finding.description);

            for evidence in &finding.evidence {
                println!("    Evidence: {}", evidence);
            }

            println!(
                "    Recommendation: {}",
                finding.recommendation
            );
        }
    }

    // SaaS Discovery
    println!();
    output::info("Starting SaaS discovery...");

    discovery::discover(&mut scan_result);

    output::success(&format!(
        "SaaS discovery completed: {} services identified.",
        scan_result.discovered_services.len()
    ));

    // Display Discovered Services
    println!();
    output::info("Discovered Services:");

    if scan_result.discovered_services.is_empty() {
        output::info("No services identified.");
    } else {
        for service in &scan_result.discovered_services {
            println!(
                "\n[+] {} ({})",
                service.name,
                service.category
            );

            println!(
                "    Confidence: {}%",
                service.confidence
            );

            for evidence in &service.evidence {
                println!("    Evidence: {}", evidence);
            }
        }
    }

    println!();
    output::success("Scan completed.");
    output::info(&format!("Scan finished at: {}", time::now()));

    Ok(())
}

