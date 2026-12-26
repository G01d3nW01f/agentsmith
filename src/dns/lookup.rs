use anyhow::Result;
use hickory_resolver::{TokioResolver, proto::rr::RecordType};

use crate::dns::records::{DnsRecord, DnsScanResult};

pub async fn enumerate(domain: &str, resolver: &TokioResolver) -> Result<DnsScanResult> {
    let mut result = DnsScanResult::new(domain.to_string());

    let record_types = [
        RecordType::A,
        RecordType::AAAA,
        RecordType::MX,
        RecordType::NS,
        RecordType::TXT,
        RecordType::CNAME,
        RecordType::CAA,
        RecordType::SRV,
    ];

    for record_type in record_types {
        match resolver.lookup(domain, record_type).await {
            Ok(response) => {
                for record in response.answers() {
                    let dns_record = DnsRecord {
                        name: record.name.to_string(),
                        record_type: format!("{:?}", record.record_type()),
                        value: record.data.to_string(),
                        ttl: Some(record.ttl),
                    };

                    result.add_record(dns_record);
                }
            }

            Err(err) => {
                tracing::debug!("DNS lookup failed: {} {:?}: {}", domain, record_type, err);
            }
        }
    }

    Ok(result)
}
