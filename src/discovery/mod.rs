//! Target discovery: Active Directory (LDAP) and host-list sources, plus TCP/445 filtering.

pub mod ldap;
pub mod ldaptcp;
pub mod ldapwire;
pub mod ports;

use crate::model::Computer;
use std::path::Path;
use std::time::Duration;

/// Build a target list from an explicit host or a host file (one per line, `#` comments allowed).
pub fn targets_from_list(
    single: Option<&str>,
    host_file: Option<&Path>,
) -> anyhow::Result<Vec<Computer>> {
    let mut out = Vec::new();
    if let Some(h) = single {
        out.push(Computer::new(h.trim()));
    }
    if let Some(path) = host_file {
        let content = std::fs::read_to_string(path)?;
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            out.push(Computer::new(line));
        }
    }
    Ok(out)
}

/// Filter computers down to those reachable on TCP/445, marking `reachable_445`.
///
/// Scheduled on the tokio [`crate::pipeline::run_bounded`] Semaphore runner with at most
/// `concurrency` checks in flight. Each blocking `connect_timeout` probe runs in `spawn_blocking`;
/// `run_bounded` preserves input order, so the returned vector keeps the input order (and thus the
/// `reachable_445` marking) identical to the previous rayon implementation. Drive it from a tokio
/// runtime (the caller's `rt.block_on`).
pub async fn filter_reachable(
    concurrency: usize,
    computers: Vec<Computer>,
    timeout: Duration,
) -> Vec<Computer> {
    crate::pipeline::run_bounded(computers, concurrency, move |mut c| async move {
        tokio::task::spawn_blocking(move || {
            c.reachable_445 = ports::is_port_open(&c.name, 445, timeout);
            c
        })
        .await
        .expect("port-reachability task panicked")
    })
    .await
}
