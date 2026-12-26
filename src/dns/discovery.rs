
use crate::dns::records::{
    DiscoveredService,
    DnsScanResult,
};

/// DNSレコードから外部サービスを検出する
pub fn discover(result: &mut DnsScanResult) {
    detect_cloudflare(result);
    detect_google_workspace(result);
    detect_microsoft_365(result);
    detect_sendgrid(result);
    detect_amazon_ses(result);
}

/// サービスを重複登録せずに追加する
fn add_service(
    result: &mut DnsScanResult,
    name: &str,
    category: &str,
    evidence: Vec<String>,
    confidence: u8,
) {
    if evidence.is_empty() {
        return;
    }

    // 同じサービスが既に登録されている場合は根拠を統合する
    if let Some(existing) = result
        .discovered_services
        .iter_mut()
        .find(|service| service.name == name)
    {
        for item in evidence {
            if !existing.evidence.contains(&item) {
                existing.evidence.push(item);
            }
        }

        existing.confidence = existing.confidence.max(confidence);
        return;
    }

    result.add_service(DiscoveredService {
        name: name.to_string(),
        category: category.to_string(),
        evidence,
        confidence,
    });
}

/// Cloudflareを検出する
fn detect_cloudflare(result: &mut DnsScanResult) {
    let evidence: Vec<String> = result
        .records
        .iter()
        .filter(|record| {
            record.record_type == "NS"
                && record.value.to_lowercase().contains("cloudflare.com")
        })
        .map(|record| {
            format!("{} {}", record.record_type, record.value)
        })
        .collect();

    add_service(
        result,
        "Cloudflare",
        "DNS / CDN / Security",
        evidence,
        95,
    );
}

/// Google Workspaceを検出する
fn detect_google_workspace(result: &mut DnsScanResult) {
    let evidence: Vec<String> = result
        .records
        .iter()
        .filter(|record| {
            record.record_type == "MX"
                && {
                    let value = record.value.to_lowercase();

                    value.contains("google.com")
                        || value.contains("googlemail.com")
                }
        })
        .map(|record| {
            format!("{} {}", record.record_type, record.value)
        })
        .collect();

    add_service(
        result,
        "Google Workspace",
        "Email / Productivity",
        evidence,
        95,
    );
}

/// Microsoft 365を検出する
fn detect_microsoft_365(result: &mut DnsScanResult) {
    let evidence: Vec<String> = result
        .records
        .iter()
        .filter(|record| {
            record.record_type == "MX"
                && record.value
                    .to_lowercase()
                    .contains("mail.protection.outlook.com")
        })
        .map(|record| {
            format!("{} {}", record.record_type, record.value)
        })
        .collect();

    add_service(
        result,
        "Microsoft 365",
        "Email / Productivity",
        evidence,
        95,
    );
}

/// SendGridを検出する
fn detect_sendgrid(result: &mut DnsScanResult) {
    let evidence: Vec<String> = result
        .records
        .iter()
        .filter(|record| {
            let value = record.value.to_lowercase();

            matches!(
                record.record_type.as_str(),
                "CNAME" | "TXT"
            ) && (
                value.contains("sendgrid.net")
                    || value.contains("sendgrid")
            )
        })
        .map(|record| {
            format!(
                "{} {} -> {}",
                record.record_type,
                record.name,
                record.value
            )
        })
        .collect();

    add_service(
        result,
        "SendGrid",
        "Email Delivery",
        evidence,
        85,
    );
}

/// Amazon SESを検出する
fn detect_amazon_ses(result: &mut DnsScanResult) {
    let evidence: Vec<String> = result
        .records
        .iter()
        .filter(|record| {
            let value = record.value.to_lowercase();

            matches!(
                record.record_type.as_str(),
                "MX" | "CNAME" | "TXT"
            ) && (
                
                //value.contains("amazonses.com")
                //    || value.contains("amazonaws.com")
                
                value.contains("amazonses.com")
                    || value.contains("_amazonses")
            )
        })
        .map(|record| {
            format!(
                "{} {} -> {}",
                record.record_type,
                record.name,
                record.value
            )
        })
        .collect();

    add_service(
        result,
        "Amazon SES",
        "Email Delivery",
        evidence,
        90,
    );
}

