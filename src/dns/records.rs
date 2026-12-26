use serde::{Deserialize, Serialize};

/// DNSから取得した個々のレコード
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsRecord {
    pub name: String,
    pub record_type: String,
    pub value: String,
    pub ttl: Option<u32>,
}

/// Findingの重要度
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FindingSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// セキュリティ上の検出事項
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    /// Findingの識別子
    pub id: String,

    /// 検出内容のタイトル
    pub title: String,

    /// 重要度
    pub severity: FindingSeverity,

    /// 検出内容の説明
    pub description: String,

    /// 検出根拠
    pub evidence: Vec<String>,

    /// 推奨される対応
    pub recommendation: String,
}

/// DNS情報から推定した外部サービス
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredService {
    /// サービス名
    pub name: String,

    /// サービスの分類
    pub category: String,

    /// 検出根拠
    pub evidence: Vec<String>,

    /// 検出の確度（0～100）
    pub confidence: u8,
}

/// DNSスキャン全体の結果
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsScanResult {
    /// スキャン対象ドメイン
    pub domain: String,

    /// 取得したDNSレコード
    pub records: Vec<DnsRecord>,

    /// セキュリティ上の検出事項
    pub findings: Vec<Finding>,

    /// 検出した外部サービス
    pub discovered_services: Vec<DiscoveredService>,
}

impl DnsScanResult {
    /// 新しいスキャン結果を作成
    pub fn new(domain: String) -> Self {
        Self {
            domain,
            records: Vec::new(),
            findings: Vec::new(),
            discovered_services: Vec::new(),
        }
    }

    /// DNSレコードを追加
    pub fn add_record(&mut self, record: DnsRecord) {
        self.records.push(record);
    }

    /// Findingを追加
    pub fn add_finding(&mut self, finding: Finding) {
        self.findings.push(finding);
    }

    /// 検出したサービスを追加
    pub fn add_service(&mut self, service: DiscoveredService) {
        self.discovered_services.push(service);
    }
}
