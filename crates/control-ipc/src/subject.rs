//! Cross-platform deterministic 64-bit Application Subject model (ADR-0014).

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const SUBJECT_ID_UNRESOLVED: u64 = 0;
pub const FNV1A64_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
pub const FNV1A64_PRIME: u64 = 0x0000_0100_0000_01b3;

pub const SKIMG2_SUBJECT_ANY: u32 = 0;
pub const SKIMG2_SUBJECT_APP: u32 = 1;
pub const SKIMG2_SUBJECT_UID: u32 = 1;
pub const SKIMG2_SUBJECT_GROUP: u32 = 2;
pub const SKIMG2_SUBJECT_DEVICE: u32 = 3;
pub const SKIMG2_SUBJECT_SUBNET: u32 = 4;

pub const MAX_SUBJECT_LEN: usize = 160;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetPlatform {
    Linux,
    Android,
}

impl TargetPlatform {
    pub const fn current() -> Self {
        #[cfg(target_os = "android")]
        {
            Self::Android
        }
        #[cfg(not(target_os = "android"))]
        {
            Self::Linux
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Android => "android",
        }
    }

    pub fn uid_subject(self, uid: u32) -> String {
        match self {
            Self::Linux => format!("linux.uid:{uid}"),
            Self::Android => format!("android.uid:{uid}"),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum ParsedSubject {
    AndroidApp(String),
    AndroidUid(u32),
    LinuxApp(String),
    LinuxSvc(String),
    LinuxUid(u32),
    DeviceIp(IpAddr),
    Subnet { network: IpAddr, prefix_len: u8 },
    WinPkg(String),
    WinSvc(String),
    WinExe(String),
    WinSys,
}

impl ParsedSubject {
    pub fn canonical(&self) -> String {
        match self {
            Self::AndroidApp(pkg) => format!("android.app:{pkg}"),
            Self::AndroidUid(uid) => format!("android.uid:{uid}"),
            Self::LinuxApp(id) => format!("linux.app:{id}"),
            Self::LinuxSvc(unit) => format!("linux.svc:{unit}"),
            Self::LinuxUid(uid) => format!("linux.uid:{uid}"),
            Self::DeviceIp(ip) => format!("device.ip:{ip}"),
            Self::Subnet { network, prefix_len } => format!("subnet:{network}/{prefix_len}"),
            Self::WinPkg(pfn) => format!("win.pkg:{pfn}"),
            Self::WinSvc(name) => format!("win.svc:{name}"),
            Self::WinExe(path) => format!("win.exe:{path}"),
            Self::WinSys => "win.sys:system".to_owned(),
        }
    }

    pub fn subject_id(&self) -> u64 {
        subject_id(&self.canonical())
    }

    pub const fn skimg2_kind(&self) -> u32 {
        match self {
            Self::DeviceIp(_) => SKIMG2_SUBJECT_DEVICE,
            Self::Subnet { .. } => SKIMG2_SUBJECT_SUBNET,
            Self::AndroidApp(_)
            | Self::AndroidUid(_)
            | Self::LinuxApp(_)
            | Self::LinuxSvc(_)
            | Self::LinuxUid(_)
            | Self::WinPkg(_)
            | Self::WinSvc(_)
            | Self::WinExe(_)
            | Self::WinSys => SKIMG2_SUBJECT_APP,
        }
    }

    pub const fn is_foreign_for(&self, platform: TargetPlatform) -> bool {
        match (self, platform) {
            (Self::DeviceIp(_) | Self::Subnet { .. }, _) => false,
            (Self::AndroidApp(_) | Self::AndroidUid(_), TargetPlatform::Android) => false,
            (Self::LinuxApp(_) | Self::LinuxSvc(_) | Self::LinuxUid(_), TargetPlatform::Linux) => {
                false
            }
            (Self::WinPkg(_) | Self::WinSvc(_) | Self::WinExe(_) | Self::WinSys, _) => true,
            (Self::AndroidApp(_) | Self::AndroidUid(_), TargetPlatform::Linux) => true,
            (Self::LinuxApp(_) | Self::LinuxSvc(_) | Self::LinuxUid(_), TargetPlatform::Android) => {
                true
            }
        }
    }

    pub const fn fallback_uid(&self) -> Option<u32> {
        match *self {
            Self::AndroidUid(uid) | Self::LinuxUid(uid) => Some(uid),
            _ => None,
        }
    }
}

#[inline]
pub fn fnv1a64_raw(bytes: &[u8]) -> u64 {
    let mut hash = FNV1A64_OFFSET_BASIS;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV1A64_PRIME);
    }
    hash
}

#[inline]
pub const fn fnv1a64_fold(raw: u64) -> u64 {
    if raw == SUBJECT_ID_UNRESOLVED {
        1
    } else {
        raw
    }
}

#[inline]
pub fn subject_id(canonical_subject: &str) -> u64 {
    if canonical_subject.is_empty() {
        return SUBJECT_ID_UNRESOLVED;
    }
    fnv1a64_fold(fnv1a64_raw(canonical_subject.as_bytes()))
}

pub fn fallback_uid_subject(platform: TargetPlatform, uid: u32) -> String {
    match platform {
        TargetPlatform::Android => format!("android.uid:{uid}"),
        TargetPlatform::Linux => format!("linux.uid:{uid}"),
    }
}

pub fn device_ip_subject(ip: IpAddr) -> String {
    format!("device.ip:{ip}")
}

pub fn subnet_subject(ip: IpAddr, prefix_len: u8) -> Result<String, String> {
    let masked = mask_ip(ip, prefix_len)?;
    Ok(format!("subnet:{masked}/{prefix_len}"))
}

fn validate_identifier(value: &str, allow_path_chars: bool) -> Result<(), String> {
    if value.is_empty() || value.len() > MAX_SUBJECT_LEN {
        return Err("subject identifier is empty or exceeds maximum length".into());
    }
    if value.bytes().any(|b| b < 0x21 || b > 0x7e) {
        return Err("subject identifier contains whitespace or non-ASCII control bytes".into());
    }
    if !allow_path_chars && value.contains('/') {
        return Err("subject identifier contains forbidden '/' character".into());
    }
    Ok(())
}

fn mask_ip(ip: IpAddr, prefix_len: u8) -> Result<IpAddr, String> {
    match ip {
        IpAddr::V4(v4) => {
            if prefix_len > 32 {
                return Err(format!("invalid IPv4 prefix length {prefix_len}"));
            }
            let mask = if prefix_len == 0 {
                0u32
            } else {
                u32::MAX << (32 - prefix_len)
            };
            Ok(IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask)))
        }
        IpAddr::V6(v6) => {
            if prefix_len > 128 {
                return Err(format!("invalid IPv6 prefix length {prefix_len}"));
            }
            let mask = if prefix_len == 0 {
                0u128
            } else {
                u128::MAX << (128 - prefix_len)
            };
            Ok(IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask)))
        }
    }
}

pub fn parse_subject(raw: &str) -> Result<ParsedSubject, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_SUBJECT_LEN {
        return Err("subject must be non-empty and within length limit".into());
    }
    let Some((prefix, value)) = trimmed.split_once(':') else {
        return Err(format!("subject '{trimmed}' missing namespace prefix"));
    };
    match prefix {
        "android.app" => {
            validate_identifier(value, false)?;
            Ok(ParsedSubject::AndroidApp(value.to_owned()))
        }
        "android.uid" => {
            let uid = value
                .parse::<u32>()
                .map_err(|_| format!("invalid android.uid '{value}'"))?;
            if uid == u32::MAX {
                return Err("android.uid cannot be sentinel u32::MAX".into());
            }
            Ok(ParsedSubject::AndroidUid(uid))
        }
        "linux.app" => {
            validate_identifier(value, false)?;
            Ok(ParsedSubject::LinuxApp(value.to_owned()))
        }
        "linux.svc" => {
            validate_identifier(value, false)?;
            Ok(ParsedSubject::LinuxSvc(value.to_owned()))
        }
        "linux.uid" => {
            let uid = value
                .parse::<u32>()
                .map_err(|_| format!("invalid linux.uid '{value}'"))?;
            if uid == u32::MAX {
                return Err("linux.uid cannot be sentinel u32::MAX".into());
            }
            Ok(ParsedSubject::LinuxUid(uid))
        }
        "device.ip" => {
            let ip = value
                .parse::<IpAddr>()
                .map_err(|_| format!("invalid device.ip '{value}'"))?;
            Ok(ParsedSubject::DeviceIp(ip))
        }
        "subnet" => {
            let Some((ip_str, pfx_str)) = value.split_once('/') else {
                return Err(format!("subnet '{value}' must be CIDR ip/prefix"));
            };
            let ip = ip_str
                .parse::<IpAddr>()
                .map_err(|_| format!("invalid subnet IP '{ip_str}'"))?;
            let prefix_len = pfx_str
                .parse::<u8>()
                .map_err(|_| format!("invalid subnet prefix '{pfx_str}'"))?;
            let network = mask_ip(ip, prefix_len)?;
            Ok(ParsedSubject::Subnet {
                network,
                prefix_len,
            })
        }
        "win.pkg" => {
            validate_identifier(value, false)?;
            Ok(ParsedSubject::WinPkg(value.to_owned()))
        }
        "win.svc" => {
            validate_identifier(value, false)?;
            Ok(ParsedSubject::WinSvc(value.to_owned()))
        }
        "win.exe" => {
            validate_identifier(value, true)?;
            Ok(ParsedSubject::WinExe(value.to_owned()))
        }
        "win.sys" => {
            if value != "system" {
                return Err(format!("win.sys only allows 'system', got '{value}'"));
            }
            Ok(ParsedSubject::WinSys)
        }
        _ => Err(format!("unsupported subject namespace '{prefix}'")),
    }
}

pub fn canonicalize_subject(raw: &str) -> Result<String, String> {
    Ok(parse_subject(raw)?.canonical())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_fnv1a64_vectors_match_c_and_java() {
        // Golden vectors shared identically across Rust, C11, and Java unit tests.
        let vectors: &[(&str, u64)] = &[
            ("android.app:com.example.browser", 0xf3c9_08ae_7bdb_9b78),
            ("android.uid:10150", 0xa615_daeb_d661_bdf3),
            ("linux.app:org.mozilla.firefox", 0x27f9_4506_ad33_e711),
            ("linux.svc:systemd-resolved.service", 0xb0a5_62f4_2a35_e202),
            ("linux.uid:1000", 0x3dc9_060a_2d08_3a78),
            ("device.ip:192.168.1.50", 0xae03_61e9_426f_c835),
            ("device.ip:fd00::5", 0x6be1_0e42_8cb5_d4c5),
            ("subnet:192.168.1.0/24", 0x7461_b7de_fd57_e0c1),
            ("win.exe:C:/Windows/System32/svchost.exe", 0x132e_20d8_caf3_c3f8),
            ("win.sys:system", 0x8d41_1e18_e8a5_080d),
        ];
        for &(s, expected) in vectors {
            let parsed = parse_subject(s).expect("golden subject parses");
            assert_eq!(parsed.canonical(), s);
            let actual = subject_id(s);
            assert_ne!(actual, SUBJECT_ID_UNRESOLVED);
            assert_eq!(
                actual, expected,
                "subject_id mismatch for {s}: got 0x{actual:016x}, expected 0x{expected:016x}"
            );
        }
    }

    #[test]
    fn zero_hash_folds_to_one_and_empty_is_unresolved() {
        assert_eq!(subject_id(""), SUBJECT_ID_UNRESOLVED);
        assert_eq!(fnv1a64_fold(0), 1);
        assert_eq!(fnv1a64_fold(42), 42);
        assert_ne!(subject_id("android.app:com.example.zero"), SUBJECT_ID_UNRESOLVED);
    }

    #[test]
    fn platform_foreign_detection_and_canonicalization() {
        let android_app = parse_subject("android.app:com.foo").unwrap();
        assert!(!android_app.is_foreign_for(TargetPlatform::Android));
        assert!(android_app.is_foreign_for(TargetPlatform::Linux));
        assert_eq!(android_app.skimg2_kind(), SKIMG2_SUBJECT_APP);

        let linux_svc = parse_subject("linux.svc:sshd.service").unwrap();
        assert!(!linux_svc.is_foreign_for(TargetPlatform::Linux));
        assert!(linux_svc.is_foreign_for(TargetPlatform::Android));

        let win_exe = parse_subject("win.exe:C:/app/foo.exe").unwrap();
        assert!(win_exe.is_foreign_for(TargetPlatform::Linux));
        assert!(win_exe.is_foreign_for(TargetPlatform::Android));

        let dev = parse_subject("device.ip:fd00:0000::0005").unwrap();
        assert_eq!(dev.canonical(), "device.ip:fd00::5");
        assert!(!dev.is_foreign_for(TargetPlatform::Linux));
        assert!(!dev.is_foreign_for(TargetPlatform::Android));
        assert_eq!(dev.skimg2_kind(), SKIMG2_SUBJECT_DEVICE);

        let sub = parse_subject("subnet:192.168.1.99/24").unwrap();
        assert_eq!(sub.canonical(), "subnet:192.168.1.0/24");
        assert!(!sub.is_foreign_for(TargetPlatform::Linux));
        assert!(!sub.is_foreign_for(TargetPlatform::Android));
        assert_eq!(sub.skimg2_kind(), SKIMG2_SUBJECT_SUBNET);

        assert!(parse_subject("unknown:123").is_err());
        assert!(parse_subject("android.uid:4294967295").is_err());
        assert!(parse_subject("win.sys:other").is_err());
    }
}
