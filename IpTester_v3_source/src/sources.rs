use std::collections::HashSet;
use std::path::Path;

pub const CLOUDFLARE: &str = "103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 104.16.0.0/13 104.24.0.0/14 \
108.162.192.0/18 131.0.72.0/22 141.101.64.0/18 162.158.0.0/15 172.64.0.0/13 173.245.48.0/20 188.114.96.0/20 \
190.93.240.0/20 197.234.240.0/22 198.41.128.0/17";
pub const AS209242: &str = include_str!("../assets/as209242.txt");
pub const GCORE: &str = include_str!("../assets/gcore.txt");
pub const GCORE_URL: &str = "https://api.gcore.com/cdn/public-ip-list";

pub struct Rng(u64);
impl Rng {
    pub fn new() -> Rng {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(1);
        Rng(t | 1)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n.max(1)
    }
}

/// (first address, number of addresses) for "a.b.c.d" or "a.b.c.d/len"
fn range(item: &str) -> Option<(u64, u64)> {
    let (ip, len) = match item.split_once('/') {
        Some((a, b)) => (a, b.parse::<u32>().ok()?),
        None => (item, 32),
    };
    if !(8..=32).contains(&len) {
        return None;
    }
    let ip: std::net::Ipv4Addr = ip.parse().ok()?;
    let size = 1u64 << (32 - len);
    let v = u32::from(ip) as u64;
    Some((v - v % size, size))
}

fn is_domain(s: &str) -> bool {
    let labels: Vec<&str> = s.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|l| !l.is_empty() && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
        && labels.last().is_some_and(|l| l.len() >= 2 && l.chars().all(|c| c.is_ascii_alphabetic()))
}

/// Extracts IPs, CIDR ranges, ip:port and domains from free text (txt or csv).
pub fn extract(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim().trim_start_matches('\u{feff}');
        if line.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = line
            .split(|c: char| c.is_whitespace() || ",;\"'|".contains(c))
            .filter(|t| !t.is_empty())
            .collect();
        for t in &tokens {
            let t = match t.rsplit_once(':') {
                Some((host, port)) if port.parse::<u16>().is_ok() => host,
                _ => t,
            };
            if range(t).is_some() || (tokens.len() == 1 && is_domain(t)) {
                out.push(t.to_string());
            }
        }
    }
    out
}

/// Picks at most `max` addresses: all of them if they fit, otherwise a uniform random sample.
pub fn pick(items: &[String], max: usize) -> Vec<String> {
    let mut rng = Rng::new();
    let mut seen = HashSet::new();
    let mut out: Vec<String> = Vec::new();
    let mut ranges = Vec::new();
    for item in items {
        match range(item) {
            Some(r) => ranges.push(r),
            None => {
                if out.len() < max && seen.insert(item.clone()) {
                    out.push(item.clone());
                }
            }
        }
    }
    let total: u64 = ranges.iter().map(|r| r.1).sum();
    let want = max - out.len();
    let text = |v: u64| std::net::Ipv4Addr::from(v as u32).to_string();
    if total <= want as u64 {
        for (start, size) in ranges {
            for v in start..start + size {
                let ip = text(v);
                if seen.insert(ip.clone()) {
                    out.push(ip);
                }
            }
        }
    } else {
        let goal = out.len() + want;
        let mut tries = 0;
        while out.len() < goal && tries < want * 20 {
            tries += 1;
            let mut k = rng.below(total);
            for &(start, size) in &ranges {
                if k < size {
                    let ip = text(start + k);
                    if seen.insert(ip.clone()) {
                        out.push(ip);
                    }
                    break;
                }
                k -= size;
            }
        }
    }
    for i in (1..out.len()).rev() {
        out.swap(i, rng.below(i as u64 + 1) as usize);
    }
    out
}

pub fn parse_gcore(json: &str) -> Option<Vec<String>> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let list: Vec<String> = v["addresses"].as_array()?.iter().filter_map(|a| a.as_str().map(String::from)).collect();
    (!list.is_empty()).then_some(list)
}

/// Official Gcore CDN list when reachable, then the saved copy, then the built-in ranges.
pub fn gcore(dir: &Path) -> (Vec<String>, &'static str) {
    let cache = dir.join("gcore_list.json");
    if let Some(text) = crate::net::fetch_text(GCORE_URL) {
        if let Some(list) = parse_gcore(&text) {
            let _ = std::fs::write(&cache, text);
            return (list, "Gcore official list");
        }
    }
    if let Some(list) = std::fs::read_to_string(&cache).ok().and_then(|t| parse_gcore(&t)) {
        return (list, "saved Gcore list");
    }
    (extract(GCORE), "built-in Gcore ranges")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn extract_and_pick() {
        let e = extract("ip,note\n1.2.3.4,a\n\"5.6.7.8:443\",b\n10.0.0.0/30\n# 9.9.9.9\nexample.com\nbad.999\n");
        assert_eq!(e, ["1.2.3.4", "5.6.7.8", "10.0.0.0/30", "example.com"]);
        assert_eq!(pick(&e, 100).len(), 7);
        assert_eq!(pick(&extract(AS209242), 500).len(), 500);
        assert!(extract(GCORE).len() > 100);
    }
}
