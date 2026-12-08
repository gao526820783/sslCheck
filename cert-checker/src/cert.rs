//! 证书探测核心：对每个 (IP, 域名) 建立带 SNI 的 TLS 连接，
//! 抓取服务端证书并解析，判定过期 / SAN / 一致性等问题。

use std::io::Read;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, Error as TlsError, SignatureScheme, StreamOwned};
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
    #[allow(dead_code)]
    pub not_before: String,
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
    let not_after = cert.validity().not_after.to_string();
    // timestamp() 返回秒，换算成天
    let days_left = (cert.validity().not_after.timestamp() - now_secs()) / 86400;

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

    let conn = match ClientConnection::new(Arc::new(config), server_name) {
        Ok(c) => c,
        Err(e) => return CheckResult { detail: format!("TLS 初始化失败: {:?}", e), ..result },
    };

    let stream = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(s) => s,
        Err(e) => return CheckResult { detail: format!("连接失败: {}", e), ..result },
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let mut tls = StreamOwned::new(conn, stream);
    // 读一个字节以驱动握手；握手完成后证书已被 verifier 捕获
    let mut buf = [0u8; 1];
    let _ = tls.read(&mut buf);

    let der = match captured.lock().unwrap().clone() {
        Some(d) => d,
        None => return CheckResult { detail: "握手未完成，未取得证书".into(), ..result },
    };

    let cert = match parse_cert(&der) {
        Some(c) => c,
        None => return CheckResult { detail: "证书解析失败".into(), ..result },
    };

    // 判定状态
    let mut status = Status::Ok;
    let detail: String;

    if cert.days_left < 0 {
        status = Status::Expired;
        detail = format!("已过期 {} 天", -cert.days_left);
    } else if !san_covers(&cert.san, domain) {
        // SAN 不匹配优先于「即将过期」提示，更准确反映问题
        status = Status::SanMismatch;
        detail = format!("SAN 不含 {}（实际: {}）", domain, cert.san.join(", "));
    } else if cert.days_left <= warn_days {
        status = Status::ExpiringSoon;
        detail = format!("剩余 {} 天", cert.days_left);
    } else {
        detail = format!("剩余 {} 天", cert.days_left);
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

        // 找出有效证书中出现次数最多的指纹；不同的标记为不一致
        let mut fingerprints: Vec<(String, String)> = Vec::new(); // (fingerprint, target)
        for r in &results {
            if let Some(c) = &r.cert {
                // 已过期的不作为基准
                if r.status != Status::Expired {
                    fingerprints.push((c.fingerprint.clone(), r.target.clone()));
                }
            }
        }

        let mut inconsistency = None;
        if fingerprints.len() >= 2 {
            use std::collections::HashMap;
            let mut counts: HashMap<&str, usize> = HashMap::new();
            for (fp, _) in &fingerprints {
                *counts.entry(fp).or_insert(0) += 1;
            }
            let majority = counts.iter().max_by_key(|(_, n)| **n).map(|(fp, _)| *fp);
            if let Some(majority) = majority {
                let mut outliers = Vec::new();
                for r in &mut results {
                    if let Some(c) = &r.cert {
                        if r.status != Status::Expired && c.fingerprint != majority {
                            // 不覆盖 SAN 的情况已有专门状态，这里只标记证书不同
                            if r.status == Status::Ok || r.status == Status::ExpiringSoon {
                                r.status = Status::Inconsistent;
                                outliers.push(format!("{} ({})", r.target, c.serial));
                            }
                        }
                    }
                }
                if !outliers.is_empty() {
                    inconsistency = Some(format!(
                        "{} 的证书与其他节点不同（多数指纹 {}…，异类指纹 {}…）",
                        outliers.join("、"),
                        &majority[..8.min(majority.len())],
                        &fingerprints
                            .iter()
                            .find(|(fp, t)| outliers.iter().any(|o| o.starts_with(t.as_str())) && fp != majority)
                            .map(|(fp, _)| fp[..8.min(fp.len())].to_string())
                            .unwrap_or_else(|| "?".into())
                    ));
                }
            }
        }

        groups.push(DomainGroup { domain: d.to_string(), results, inconsistency });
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
