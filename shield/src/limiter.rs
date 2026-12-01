//! Per-IP rate limiting (token bucket) and automatic bans for clients that
//! keep tripping the rules.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};

pub enum Verdict {
    Allow,
    RateLimited,
    Banned,
}

struct Entry {
    tokens: f64,
    last: Instant,
    strikes: u32,
    window: Instant,
    banned_until: Option<Instant>,
}

pub struct Limiter {
    rate: f64,
    burst: f64,
    ban_strikes: u32,
    ban_for: Duration,
    map: Mutex<HashMap<IpAddr, Entry>>,
}

impl Limiter {
    pub fn new(rate: f64, burst: f64, ban_strikes: u32, ban_secs: u64) -> Self {
        Limiter { rate, burst, ban_strikes, ban_for: Duration::from_secs(ban_secs), map: Mutex::new(HashMap::new()) }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<IpAddr, Entry>> {
        // A panic elsewhere must never take the limiter down with it.
        self.map.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn entry<'a>(m: &'a mut HashMap<IpAddr, Entry>, ip: IpAddr, burst: f64) -> &'a mut Entry {
        let now = Instant::now();
        m.entry(ip).or_insert_with(|| Entry { tokens: burst, last: now, strikes: 0, window: now, banned_until: None })
    }

    pub fn check(&self, ip: IpAddr) -> Verdict {
        let now = Instant::now();
        let mut m = self.lock();
        let e = Self::entry(&mut m, ip, self.burst);
        if let Some(until) = e.banned_until {
            if now < until {
                return Verdict::Banned;
            }
            e.banned_until = None;
            e.strikes = 0;
        }
        let elapsed = now.duration_since(e.last).as_secs_f64();
        e.last = now;
        if self.rate <= 0.0 {
            return Verdict::Allow;
        }
        e.tokens = (e.tokens + elapsed * self.rate).min(self.burst);
        if e.tokens < 1.0 {
            return Verdict::RateLimited;
        }
        e.tokens -= 1.0;
        Verdict::Allow
    }

    /// Record a blocked attack. Returns true when this strike triggers a ban.
    pub fn strike(&self, ip: IpAddr) -> bool {
        if self.ban_strikes == 0 {
            return false;
        }
        let now = Instant::now();
        let mut m = self.lock();
        let e = Self::entry(&mut m, ip, self.burst);
        if now.duration_since(e.window) > Duration::from_secs(300) {
            e.window = now;
            e.strikes = 0;
        }
        e.strikes += 1;
        if e.strikes >= self.ban_strikes {
            e.banned_until = Some(now + self.ban_for);
            return true;
        }
        false
    }

    pub fn cleanup(&self) {
        let now = Instant::now();
        self.lock().retain(|_, e| {
            e.banned_until.map(|u| u > now).unwrap_or(false) || now.duration_since(e.last) < Duration::from_secs(600)
        });
    }

    pub fn banned(&self) -> usize {
        let now = Instant::now();
        self.lock().values().filter(|e| e.banned_until.map(|u| u > now).unwrap_or(false)).count()
    }
}
