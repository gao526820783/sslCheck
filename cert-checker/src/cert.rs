//! 证书探测核心：对每个 (IP, 域名) 建立带 SNI 的 TLS 连接，
//! 抓取服务端证书并解析，判定过期 / SAN / 一致性等问题。

use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use sha2::{Digest, Sha256};
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::{FromDer, X509Certificate};

/// 检测结论
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// 证书有效，SAN 覆盖，且未过期
    Ok,
    /// 已过期
    Expired,
    /// 尚未生效（notBefore 在当前时间之后）
    NotYetValid,
    /// 即将过期（默认 30 天内）
    ExpiringSoon,
    /// SAN 不包含目标域名（或通配符不匹配）
    SanMismatch,
    /// 连不上 / 握手失败 / 超时
    Unreachable,
    /// 同一域名下，该 IP 的证书指纹与其他 IP 不一致（漏换）
    Inconsistent,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::Ok => "正常",
            Status::Expired => "已过期",
            Status::NotYetValid => "尚未生效",
            Status::ExpiringSoon => "即将过期",
            Status::SanMismatch => "SAN 不匹配",
            Status::Unreachable => "无法连接",
            Status::Inconsistent => "证书不一致",
        }
    }
}

/// 证书解析结果
#[derive(Debug, Clone)]
pub struct CertInfo {
    pub cn: String,
    pub issuer: String,
    pub serial: String,
    pub not_before: String,
    /// notBefore 的 Unix 秒级时间戳，用于判断证书是否尚未生效
    pub not_before_ts: i64,
    pub not_after: String,
    pub days_left: i64,
    pub san: Vec<String>,
    pub fingerprint: String,
}

/// 单个 (域名, IP) 的检测结果
#[derive(Debug, Clone)]
pub struct CheckResult {
    #[allow(dead_code)]
    pub domain: String,
    pub target: String,
    pub status: Status,
    pub cert: Option<CertInfo>,
    pub detail: String,
}

/// 一个域名下所有 IP 的结果
#[derive(Debug, Clone)]
pub struct DomainGroup {
    pub domain: String,
    pub results: Vec<CheckResult>,
    /// 该域名下证书指纹不一致的说明（若有）
    pub inconsistency: Option<String>,
    /// 本次检测使用的过期预警阈值（「剩余」列着色用）
    pub warn_days: i64,
}

/// 抓取服务端证书的 verifier：跳过校验，只把 leaf 证书 DER 存下来
#[derive(Debug)]
struct CaptureVerifier {
    captured: Arc<Mutex<Option<Vec<u8>>>>,
}

impl ServerCertVerifier for CaptureVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        *self.captured.lock().unwrap() = Some(end_entity.as_ref().to_vec());
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 判断 SAN 是否覆盖域名（支持通配符，只匹配一级子域）
fn san_covers(san: &[String], domain: &str) -> bool {
    let d = domain.trim().trim_end_matches('.').to_lowercase();
    for name in san {
        let n = name.trim().trim_end_matches('.').to_lowercase();
        if n == d {
            return true;
        }
        if let Some(suffix) = n.strip_prefix("*.") {
            if let Some(sub) = d.strip_suffix(&format!(".{}", suffix)) {
                if !sub.is_empty() && !sub.contains('.') {
                    return true;
                }
            }
        }
    }
    false
}

/// 解析 CertificateDer
fn parse_cert(der: &[u8]) -> Option<CertInfo> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;

    let cn = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|attr| attr.as_str().ok())
        .unwrap_or("")
        .to_string();

    let issuer = cert.issuer().to_string();

    let serial = format!("{:X}", cert.serial);

    let not_before = cert.validity().not_before.to_string();
    let not_before_ts = cert.validity().not_before.timestamp();
    let not_after = cert.validity().not_after.to_string();
    // timestamp() 返回秒，换算成天；用 div_euclid 向下取整，
    // 否则刚过期不足 1 天的证书会被截断成 0 天，漏判为「未过期」
    let days_left = (cert.validity().not_after.timestamp() - now_secs()).div_euclid(86400);

    let mut san = Vec::new();
    for ext in cert.extensions() {
        if let ParsedExtension::SubjectAlternativeName(san_ext) = ext.parsed_extension() {
            for name in &san_ext.general_names {
                if let GeneralName::DNSName(dns) = name {
                    san.push((*dns).to_string());
                }
            }
        }
    }

    let mut hasher = Sha256::new();
    hasher.update(der);
    let fingerprint = format!("{:x}", hasher.finalize());

    Some(CertInfo {
        cn,
        issuer,
        serial,
        not_before,
        not_before_ts,
        not_after,
        days_left,
        san,
        fingerprint,
    })
}

/// 对单个 (target, domain) 做检测
///
/// `target` 支持 `ip`、`ip:port`、`[ipv6]:port`
pub fn check_one(target: &str, domain: &str, default_port: u16, timeout_ms: u64, warn_days: i64) -> CheckResult {
    let result = CheckResult {
        domain: domain.to_string(),
        target: target.to_string(),
        status: Status::Unreachable,
        cert: None,
        detail: String::new(),
    };

    let t = target.trim();
    if t.is_empty() {
        return CheckResult { detail: "目标为空".into(), ..result };
    }

    // 拆分 host / port
    let (host, port) = if let Some(rest) = t.strip_prefix('[') {
        // [ipv6]:port
        if let Some(end) = rest.find(']') {
            let h = rest[..end].to_string();
            let p = rest[end + 1..]
                .strip_prefix(':')
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(default_port);
            (h, p)
        } else {
            (t.to_string(), default_port)
        }
    } else if t.matches(':').count() == 1 {
        // ipv4:port 或 hostname:port
        let mut parts = t.rsplitn(2, ':');
        let p = parts.next().unwrap_or("");
        let h = parts.next().unwrap_or("");
        if let Ok(port) = p.parse::<u16>() {
            (h.to_string(), port)
        } else {
            (t.to_string(), default_port)
        }
    } else {
        // ipv6 裸地址或纯 IP
        (t.to_string(), default_port)
    };

    let addr = match (host.as_str(), port).to_socket_addrs() {
        Ok(mut iter) => match iter.next() {
            Some(a) => a,
            None => return CheckResult { detail: "无法解析目标地址".into(), ..result },
        },
        Err(e) => return CheckResult { detail: format!("地址解析失败: {}", e), ..result },
    };

    let timeout = Duration::from_millis(timeout_ms.max(500));

    // 安装 rustls 加密提供者（幂等）；忽略 deprecated 警告（ring 仍完全可用）
    #[allow(deprecated)]
    {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }

    let captured = Arc::new(Mutex::new(None));
    let config = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(CaptureVerifier { captured: captured.clone() }))
        .with_no_client_auth();

    let server_name = match ServerName::try_from(domain.trim().to_string()) {
        Ok(s) => s,
        Err(e) => return CheckResult { detail: format!("域名无效: {:?}", e), ..result },
    };

    let mut conn = match ClientConnection::new(Arc::new(config), server_name) {
        Ok(c) => c,
        Err(e) => return CheckResult { detail: format!("TLS 初始化失败: {:?}", e), ..result },
    };

    let mut stream = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(s) => s,
        Err(e) => return CheckResult { detail: format!("连接失败: {}", e), ..result },
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    // 只驱动握手，握手完成即停：握手完成后证书已被 verifier 捕获。
    // 不再额外 read 等待应用数据，否则每个组合都要白等满超时。
    let mut handshake_err = None;
    while conn.is_handshaking() {
        match conn.complete_io(&mut stream) {
            Ok((0, 0)) => break, // 无进展，避免空转
            Ok(_) => {}
            Err(e) => {
                handshake_err = Some(e);
                break;
            }
        }
    }

    let der = match captured.lock().unwrap().clone() {
        Some(d) => d,
        None => {
            let detail = match handshake_err {
                Some(e) => format!("握手失败: {}", e),
                None => "握手未完成，未取得证书".to_string(),
            };
            return CheckResult { detail, ..result };
        }
    };

    let cert = match parse_cert(&der) {
        Some(c) => c,
        None => return CheckResult { detail: "证书解析失败".into(), ..result },
    };

    // 老证书可能没有 SAN 扩展，此时回退到 CN 判断
    let covered = if cert.san.is_empty() {
        san_covers(std::slice::from_ref(&cert.cn), domain)
    } else {
        san_covers(&cert.san, domain)
    };
    let cn_note = if cert.san.is_empty() { "（无 SAN 扩展，按 CN 匹配）" } else { "" };

    // 判定状态
    let mut status = Status::Ok;
    let detail: String;

    if cert.not_before_ts > now_secs() {
        status = Status::NotYetValid;
        detail = format!("尚未生效，{} 起生效", cert.not_before);
    } else if cert.days_left < 0 {
        status = Status::Expired;
        detail = format!("已过期 {} 天", -cert.days_left);
    } else if !covered {
        // SAN 不匹配优先于「即将过期」提示，更准确反映问题
        status = Status::SanMismatch;
        detail = if cert.san.is_empty() {
            format!("CN 不含 {}（实际: {}）{}", domain, cert.cn, cn_note)
        } else {
            format!("SAN 不含 {}（实际: {}）", domain, cert.san.join(", "))
        };
    } else if cert.days_left <= warn_days {
        status = Status::ExpiringSoon;
        detail = format!("剩余 {} 天{}", cert.days_left, cn_note);
    } else {
        detail = format!("剩余 {} 天{}", cert.days_left, cn_note);
    }

    CheckResult { status, cert: Some(cert), detail, ..result }
}

/// 批量检测并按域名分组，同时标记同域名下证书不一致的节点
pub fn check_all(
    domains: &[String],
    targets: &[String],
    port: u16,
    timeout_ms: u64,
    warn_days: i64,
) -> Vec<DomainGroup> {
    let mut groups = Vec::new();

    for domain in domains {
        let d = domain.trim();
        if d.is_empty() {
            continue;
        }
        let mut results = Vec::new();
        for target in targets {
            if target.trim().is_empty() {
                continue;
            }
            results.push(check_one(target, d, port, timeout_ms, warn_days));
        }

        // 找出「证书确实覆盖该域名」的节点中出现次数最多的指纹；不同的标记为不一致。
        // SAN 不匹配的节点拿到的是服务端默认证书，不参与基准，
        // 否则默认证书占多数时会把唯一配置正确的节点误判为不一致。
        let mut fingerprints: Vec<String> = Vec::new();
        for r in &results {
            if let Some(c) = &r.cert {
                if matches!(r.status, Status::Ok | Status::ExpiringSoon) {
                    fingerprints.push(c.fingerprint.clone());
                }
            }
        }

        let mut inconsistency = None;
        if fingerprints.len() >= 2 {
            use std::collections::HashMap;
            let mut counts: HashMap<&str, usize> = HashMap::new();
            for fp in &fingerprints {
                *counts.entry(fp.as_str()).or_insert(0) += 1;
            }
            let max = counts.values().copied().max().unwrap_or(0);
            let mut top: Vec<&str> = counts
                .iter()
                .filter(|(_, n)| **n == max)
                .map(|(fp, _)| *fp)
                .collect();
            top.sort_unstable(); // 保证提示文案顺序稳定
            if top.len() > 1 {
                // 平票：无法判定基准，不标记任何节点，避免随机结果与误报
                inconsistency = Some(format!(
                    "该域名下存在 {} 种证书且数量并列（各 {} 个节点），无法判定基准，请人工确认",
                    top.len(),
                    max
                ));
            } else if let Some(majority) = top.first().copied() {
                // (target, serial, 指纹前 8 位)
                let mut outliers: Vec<(String, String, String)> = Vec::new();
                for r in &mut results {
                    if let Some(c) = &r.cert {
                        // 只标记证书覆盖该域名、但指纹与多数不同的节点；
                        // 过期 / SAN 不匹配 / 无法连接已有专门状态
                        if matches!(r.status, Status::Ok | Status::ExpiringSoon)
                            && c.fingerprint != majority
                        {
                            r.status = Status::Inconsistent;
                            // 状态被覆盖，detail 里补上剩余天数，避免丢失「即将过期」信号
                            r.detail = format!("证书与其他节点不同；剩余 {} 天", c.days_left);
                            outliers.push((
                                r.target.clone(),
                                c.serial.clone(),
                                c.fingerprint[..8.min(c.fingerprint.len())].to_string(),
                            ));
                        }
                    }
                }
                if !outliers.is_empty() {
                    inconsistency = Some(format!(
                        "{} 的证书与其他节点不同（多数指纹 {}…，异类指纹 {}…）",
                        outliers
                            .iter()
                            .map(|(t, s, _)| format!("{} ({})", t, s))
                            .collect::<Vec<_>>()
                            .join("、"),
                        &majority[..8.min(majority.len())],
                        outliers
                            .iter()
                            .map(|(_, _, fp)| fp.as_str())
                            .collect::<Vec<_>>()
                            .join("、")
                    ));
                }
            }
        }

        groups.push(DomainGroup { domain: d.to_string(), results, inconsistency, warn_days });
    }

    groups
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_san_covers() {
        let san = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();

        // 精确匹配
        assert!(san_covers(&san(&["api.admin.bms16.com"]), "api.admin.bms16.com"));
        // 通配符一级子域
        assert!(san_covers(&san(&["*.bms16.com", "bms16.com"]), "memberapi.bms16.com"));
        // 通配符不匹配多级
        assert!(!san_covers(&san(&["*.bms16.com"]), "a.b.bms16.com"));
        // 不匹配
        assert!(!san_covers(&san(&["api.app.bms16.com"]), "rt.bms18.net"));
        // 大小写不敏感
        assert!(san_covers(&san(&["*.BMS16.COM"]), "bmsapi.bms16.com"));
    }

    #[test]
    fn test_real_tls_probe() {
        // 真实探测：47.98.252.3 上的 api.admin.bms16.com（已修复，应为 WoTrus 新证）
        let r = check_one("47.98.252.3", "api.admin.bms16.com", 443, 8000, 30);
        println!("target={} domain={} status={:?} detail={}", r.target, r.domain, r.status, r.detail);
        if let Some(c) = &r.cert {
            println!("  CN={} issuer={} serial={} not_after={} days_left={} san={:?}",
                c.cn, c.issuer, c.serial, c.not_after, c.days_left, c.san);
        }
        assert_eq!(r.status, Status::Ok, "已修复的节点应返回正常");
        assert!(r.cert.as_ref().unwrap().issuer.contains("WoTrus"));
    }

    #[test]
    fn test_real_tls_probe_san_mismatch() {
        // 该 IP 未配置 rt.bms18.net，会回落到默认证书 -> SAN 不匹配
        let r = check_one("118.31.220.43", "memberapi.bms16.com", 443, 8000, 30);
        println!("target={} domain={} status={:?} detail={}", r.target, r.domain, r.status, r.detail);
        assert_eq!(r.status, Status::SanMismatch, "未配置该域名的节点应报 SAN 不匹配");
    }
}
