use anyhow::Result;
use hickory_resolver::{TokioResolver, proto::rr::RecordType};

use crate::dns::records::{DnsRecord, DnsScanResult, Finding, FindingSeverity};

/// DNSレコードを分析する
pub async fn analyze(result: &mut DnsScanResult, resolver: &TokioResolver) -> Result<()> {
    analyze_spf(result);
    analyze_mx(result);

    analyze_dmarc(result, resolver).await?;

    Ok(())
}

/// SPFレコードを分析する
fn analyze_spf(result: &mut DnsScanResult) {
    let spf_records: Vec<String> = result
        .records
        .iter()
        .filter(|record| record.record_type == "TXT" && record.value.trim().starts_with("v=spf1"))
        .map(|record| record.value.clone())
        .collect();

    if spf_records.is_empty() {
        result.add_finding(Finding {
            id: "DNS-SPF-001".to_string(),
            title: "SPF record not found".to_string(),
            severity: FindingSeverity::Medium,
            description: "No SPF record was found in the domain's TXT records.".to_string(),
            evidence: vec![
                "No TXT record beginning with v=spf1 was found.".to_string(),
            ],
            recommendation: "If this domain sends email, publish an SPF record that authorizes its legitimate sending sources.".to_string(),
        });

        return;
    }

    if spf_records.len() > 1 {
        result.add_finding(Finding {
            id: "DNS-SPF-002".to_string(),
            title: "Multiple SPF records detected".to_string(),
            severity: FindingSeverity::High,
            description: "Multiple SPF records were found. This can cause SPF PermError."
                .to_string(),
            evidence: spf_records,
            recommendation: "Merge the authorized sending mechanisms into a single SPF record."
                .to_string(),
        });

        return;
    }

    let spf = &spf_records[0];

    if spf.contains("-all") {
        tracing::info!("SPF policy: hard fail (-all)");
    } else if spf.contains("~all") {
        tracing::info!("SPF policy: soft fail (~all)");
    } else if spf.contains("?all") {
        tracing::info!("SPF policy: neutral (?all)");
    } else if spf.contains("+all") {
        result.add_finding(Finding {
            id: "DNS-SPF-003".to_string(),
            title: "SPF allows all senders".to_string(),
            severity: FindingSeverity::High,
            description: "The SPF record contains +all, which permits any sender.".to_string(),
            evidence: vec![spf.clone()],
            recommendation: "Review the SPF policy and restrict it to legitimate sending sources."
                .to_string(),
        });
    } else {
        tracing::info!("SPF record found; policy requires further review.");
    }
}

/// MXレコードを分析する
fn analyze_mx(result: &mut DnsScanResult) {
    let mx_records: Vec<String> = result
        .records
        .iter()
        .filter(|record| record.record_type == "MX")
        .map(|record| record.value.clone())
        .collect();

    if mx_records.is_empty() {
        result.add_finding(Finding {
            id: "DNS-MX-001".to_string(),
            title: "MX record not found".to_string(),
            severity: FindingSeverity::Info,
            description: "No MX record was found for this domain.".to_string(),
            evidence: vec!["No MX records were returned by the DNS lookup.".to_string()],
            recommendation:
                "If this domain should receive email, configure the appropriate MX records."
                    .to_string(),
        });

        return;
    }

    let has_null_mx = mx_records.iter().any(|value| {
        let normalized = value.trim();

        normalized == "0 ." || normalized == "."
    });

    if has_null_mx {
        result.add_finding(Finding {
            id: "DNS-MX-002".to_string(),
            title: "Null MX detected".to_string(),
            severity: FindingSeverity::Info,
            description: "The domain explicitly indicates that it does not accept email.".to_string(),
            evidence: mx_records,
            recommendation: "No action is required if the domain is intentionally configured not to receive email.".to_string(),
        });
    }
}

/// DMARCレコードをDNSから取得して分析する
async fn analyze_dmarc(result: &mut DnsScanResult, resolver: &TokioResolver) -> Result<()> {
    let domain = result.domain.trim_end_matches('.');
    let dmarc_domain = format!("_dmarc.{}", domain);

    let response = match resolver
        .lookup(dmarc_domain.as_str(), RecordType::TXT)
        .await
    {
        Ok(response) => response,
        Err(err) => {
            tracing::debug!("DMARC lookup failed for {}: {}", dmarc_domain, err);

            result.add_finding(Finding {
                id: "DNS-DMARC-001".to_string(),
                title: "DMARC record not found".to_string(),
                severity: FindingSeverity::Medium,
                description: "No DMARC TXT record was returned for the domain.".to_string(),
                evidence: vec![
                    format!("TXT lookup: {}", dmarc_domain),
                    format!("DNS response: {}", err),
                ],
                recommendation:
                    "If this domain sends email, consider publishing a DMARC record at _dmarc."
                        .to_string(),
            });

            return Ok(());
        }
    };

    let mut dmarc_records = Vec::new();

    for record in response.answers() {
        if record.record_type() != RecordType::TXT {
            continue;
        }

        let value = record.data.to_string();

        let dns_record = DnsRecord {
            name: record.name.to_string(),
            record_type: "TXT".to_string(),
            value: value.clone(),
            ttl: Some(record.ttl),
        };

        result.add_record(dns_record);

        if value.contains("v=DMARC1") {
            dmarc_records.push(value);
        }
    }

    if dmarc_records.is_empty() {
        result.add_finding(Finding {
            id: "DNS-DMARC-001".to_string(),
            title: "DMARC record not found".to_string(),
            severity: FindingSeverity::Medium,
            description: "No valid DMARC record was found at the _dmarc hostname.".to_string(),
            evidence: vec![format!("TXT lookup: {}", dmarc_domain)],
            recommendation: "If this domain sends email, publish a valid DMARC record.".to_string(),
        });

        return Ok(());
    }

    if dmarc_records.len() > 1 {
        result.add_finding(Finding {
            id: "DNS-DMARC-002".to_string(),
            title: "Multiple DMARC records detected".to_string(),
            severity: FindingSeverity::High,
            description: "Multiple DMARC records were found. This can make DMARC evaluation fail."
                .to_string(),
            evidence: dmarc_records,
            recommendation: "Ensure that only one DMARC policy record is published.".to_string(),
        });

        return Ok(());
    }

    let dmarc = &dmarc_records[0];

    if dmarc.contains("p=none") {
        result.add_finding(Finding {
            id: "DNS-DMARC-003".to_string(),
            title: "DMARC monitoring policy configured".to_string(),
            severity: FindingSeverity::Info,
            description: "The DMARC policy is set to none. Messages that fail DMARC are not requested to be quarantined or rejected by this policy.".to_string(),
            evidence: vec![dmarc.clone()],
            recommendation: "Review DMARC reports and consider moving to quarantine or reject after validating legitimate sending sources.".to_string(),
        });
    } else if dmarc.contains("p=quarantine") {
        tracing::info!("DMARC policy: quarantine");
    } else if dmarc.contains("p=reject") {
        tracing::info!("DMARC policy: reject");
    } else {
        result.add_finding(Finding {
            id: "DNS-DMARC-004".to_string(),
            title: "DMARC policy requires review".to_string(),
            severity: FindingSeverity::Low,
            description: "A DMARC record was found, but its policy could not be identified by the current parser.".to_string(),
            evidence: vec![dmarc.clone()],
            recommendation: "Review the DMARC record and verify that its policy tag is valid.".to_string(),
        });
    }

    Ok(())
}
