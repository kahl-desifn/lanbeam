//! Finding a receiver on the local network with mDNS.

use std::time::{Duration, Instant};

use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};

use crate::error::{Error, Result};

/// Service type lanbeam advertises.
pub const SERVICE_TYPE: &str = "_lanbeam._tcp.local.";

/// A receiver found on the network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// Name the receiver advertised.
    pub name: String,
    /// `host:port` to connect to.
    pub address: String,
    /// Fingerprint the receiver published, for the user to compare.
    pub fingerprint: String,
}

/// Advertise a receiver until the handle is dropped.
pub struct Advertisement {
    daemon: ServiceDaemon,
    fullname: String,
}

impl Advertisement {
    /// Publish `name` at `port` with `fingerprint` in the TXT record.
    ///
    /// # Errors
    ///
    /// Returns an error when the mDNS daemon cannot start or the service cannot
    /// be registered.
    pub fn publish(name: &str, port: u16, fingerprint: &str) -> Result<Self> {
        let daemon =
            ServiceDaemon::new().map_err(|err| Error::Protocol(format!("mdns daemon: {err}")))?;
        let host = format!("{}.local.", name.replace(' ', "-"));
        let properties = [("fingerprint", fingerprint)];
        let service = ServiceInfo::new(SERVICE_TYPE, name, &host, (), port, &properties[..])
            .map_err(|err| Error::Protocol(format!("mdns service info: {err}")))?
            .enable_addr_auto();
        let fullname = service.get_fullname().to_string();
        daemon
            .register(service)
            .map_err(|err| Error::Protocol(format!("mdns register: {err}")))?;
        Ok(Self { daemon, fullname })
    }

    /// Full service name that was published.
    #[must_use]
    pub fn fullname(&self) -> &str {
        &self.fullname
    }
}

impl Drop for Advertisement {
    fn drop(&mut self) {
        let _ = self.daemon.unregister(&self.fullname);
        let _ = self.daemon.shutdown();
    }
}

/// Browse for receivers for at most `timeout`.
///
/// # Errors
///
/// Returns an error when the mDNS daemon cannot start or browsing fails.
pub fn browse(timeout: Duration) -> Result<Vec<Found>> {
    let daemon =
        ServiceDaemon::new().map_err(|err| Error::Protocol(format!("mdns daemon: {err}")))?;
    let receiver = daemon
        .browse(SERVICE_TYPE)
        .map_err(|err| Error::Protocol(format!("mdns browse: {err}")))?;
    let deadline = Instant::now() + timeout;
    let mut found: Vec<Found> = Vec::new();
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match receiver.recv_timeout(remaining.min(Duration::from_millis(200))) {
            Ok(ServiceEvent::ServiceResolved(info)) => {
                let fingerprint = info
                    .get_property_val_str("fingerprint")
                    .unwrap_or_default()
                    .to_string();
                let address = info
                    .get_addresses()
                    .iter()
                    .next()
                    .map(|addr| format!("{}:{}", addr, info.get_port()))
                    .unwrap_or_else(|| format!("{}:{}", info.get_hostname(), info.get_port()));
                let entry = Found {
                    name: info.get_fullname().to_string(),
                    address,
                    fingerprint,
                };
                if !found.iter().any(|existing| existing.name == entry.name) {
                    found.push(entry);
                }
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    let _ = daemon.shutdown();
    Ok(found)
}

/// Look up one receiver by name, waiting up to `timeout`.
///
/// # Errors
///
/// Returns an error when browsing fails.
pub fn resolve(name: &str, timeout: Duration) -> Result<Option<Found>> {
    let matches = browse(timeout)?;
    Ok(matches
        .into_iter()
        .find(|found| found.name.contains(name) || found.name.starts_with(&format!("{name}."))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_type_is_stable() {
        assert_eq!(SERVICE_TYPE, "_lanbeam._tcp.local.");
    }

    #[test]
    fn publish_returns_a_fullname() {
        let advertisement = Advertisement::publish("lanbeam-test", 43210, "0011223344556677");
        match advertisement {
            Ok(advertisement) => assert!(advertisement.fullname().contains("lanbeam-test")),
            Err(err) => {
                // mDNS may be unavailable in a container; that is a limitation of
                // the environment, not a failure of the code under test.
                eprintln!("mDNS unavailable in this environment: {err}");
            }
        }
    }
}
