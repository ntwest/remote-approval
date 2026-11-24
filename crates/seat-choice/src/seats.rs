//! The seats file: root-owned, one seat per line, `<name> <address> [<address>...]`, `#` comments
//! and blank lines skipped. polkit's helper has no network, so names cannot be looked up through
//! DNS there. A line with an invalid name, no address or an unparsable address is skipped whole,
//! so every name here can be resolved.

use std::net::IpAddr;

use crate::valid_seat;

/// The parsed seats file.
#[derive(Debug, Clone, Default)]
pub struct SeatFile {
    seats: Vec<(String, Vec<IpAddr>)>,
}

impl SeatFile {
    /// Parses the file's text.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        let seats = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .filter_map(|l| {
                let mut parts = l.split_whitespace();
                let name = parts.next().filter(|n| valid_seat(n) && *n != "auto")?;
                let addrs: Option<Vec<IpAddr>> = parts.map(|a| a.parse().ok()).collect();
                addrs
                    .filter(|a| !a.is_empty())
                    .map(|a| (name.to_owned(), a))
            })
            .collect();
        Self { seats }
    }

    /// Reads and parses `path`; a missing or unreadable file has no seats.
    #[must_use]
    pub fn read(path: &std::path::Path) -> Self {
        Self::parse(&std::fs::read_to_string(path).unwrap_or_default())
    }

    /// The seat names, in file order.
    #[must_use]
    pub fn names(&self) -> Vec<&str> {
        self.seats.iter().map(|(n, _)| n.as_str()).collect()
    }

    /// The addresses of `seat`, or none.
    #[must_use]
    pub fn addresses(&self, seat: &str) -> Vec<IpAddr> {
        self.seats
            .iter()
            .find(|(n, _)| n == seat)
            .map_or_else(Vec::new, |(_, a)| a.clone())
    }

    /// The seat `ip` belongs to.
    #[must_use]
    pub fn seat_for(&self, ip: IpAddr) -> Option<String> {
        self.seats
            .iter()
            .find(|(_, addrs)| addrs.contains(&ip))
            .map(|(n, _)| n.clone())
    }
}
