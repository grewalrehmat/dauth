use std::io::Write;
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};
use std::time::Duration;

use thiserror::Error;

use crate::{EtherType, InterfaceIdentity};

#[derive(Debug, Error)]
pub enum FirewallError {
    #[error("interface name is invalid for nftables")]
    InvalidInterface,
    #[error("nftables executable is unavailable or failed: {0}")]
    Command(String),
    #[error("an nftables table with the DAuth name exists but is not owned by DAuth")]
    TableCollision,
    #[error("DAuth nftables policy did not verify after installation")]
    VerificationFailed,
    #[error("protected IPv4 authorization failed: {0}")]
    AuthorizationFailed(String),
    #[error("authorized IPv4 revocation failed: {0}")]
    RevocationFailed(String),
}

/// Ownership token for one interface-scoped DAuth firewall table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnforcementLease {
    interface: String,
    table: String,
    marker: String,
    ethertype: EtherType,
}

#[derive(Clone, Debug, Default)]
pub struct NftEnforcer;

impl NftEnforcer {
    pub fn install_and_verify(
        &self,
        interface: &InterfaceIdentity,
        ethertype: EtherType,
    ) -> Result<EnforcementLease, FirewallError> {
        if interface.name.is_empty()
            || interface.name.len() > 15
            || !interface
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        {
            return Err(FirewallError::InvalidInterface);
        }
        let table = format!("dauth_m3_i{}", interface.index);
        let marker = format!(
            "DAUTH-M3-IPMAC:{}:0x{:04x}",
            interface.index,
            ethertype.value()
        );
        let lease = EnforcementLease {
            interface: interface.name.clone(),
            table,
            marker,
            ethertype,
        };

        match nft_output(["list", "table", "netdev", &lease.table]) {
            Ok(output) => {
                let text = String::from_utf8_lossy(&output.stdout);
                if !text.contains(&lease.marker) {
                    return Err(FirewallError::TableCollision);
                }
                verify_table(&lease, &text)?;
                nft_input(&format!(
                    "flush set netdev {} authorized_bindings\n",
                    lease.table
                ))?;
            }
            Err(_) => {
                nft_input(&render_table(&lease))?;
            }
        }
        let output = nft_output(["list", "table", "netdev", &lease.table])
            .map_err(|error| FirewallError::Command(error.to_string()))?;
        verify_table(&lease, &String::from_utf8_lossy(&output.stdout))?;
        Ok(lease)
    }

    pub fn verify(&self, lease: &EnforcementLease) -> Result<(), FirewallError> {
        let output = nft_output(["list", "table", "netdev", &lease.table])
            .map_err(|error| FirewallError::Command(error.to_string()))?;
        verify_table(lease, &String::from_utf8_lossy(&output.stdout))
    }

    /// Authorize only the exact authenticated IP/MAC tuple.
    pub fn authorize_binding(
        &self,
        lease: &EnforcementLease,
        ip: Ipv4Addr,
        mac: [u8; 6],
        lifetime: Duration,
    ) -> Result<(), FirewallError> {
        self.verify(lease)?;
        let seconds = lifetime.as_secs();
        if seconds == 0 {
            return Err(FirewallError::AuthorizationFailed(
                "lifetime is already expired".into(),
            ));
        }
        let add = format!(
            "add element netdev {} authorized_bindings {{ {} . {} timeout {}s }}\n",
            lease.table,
            ip,
            format_mac(mac),
            seconds
        );
        if nft_input(&add).is_err() {
            let replace = format!(
                "replace element netdev {} authorized_bindings {{ {} . {} timeout {}s }}\n",
                lease.table,
                ip,
                format_mac(mac),
                seconds
            );
            nft_input(&replace)
                .map_err(|error| FirewallError::AuthorizationFailed(error.to_string()))?;
        }
        Ok(())
    }

    pub fn revoke_binding(
        &self,
        lease: &EnforcementLease,
        ip: Ipv4Addr,
        mac: [u8; 6],
    ) -> Result<(), FirewallError> {
        self.verify(lease)?;
        let output = nft_output(["list", "set", "netdev", &lease.table, "authorized_bindings"])
            .map_err(|error| FirewallError::Command(error.to_string()))?;
        let tuple = format!("{} . {}", ip, format_mac(mac));
        if !String::from_utf8_lossy(&output.stdout).contains(&tuple) {
            return Ok(());
        }
        let delete = format!(
            "delete element netdev {} authorized_bindings {{ {} . {} }}\n",
            lease.table,
            ip,
            format_mac(mac)
        );
        nft_input(&delete).map_err(|error| FirewallError::RevocationFailed(error.to_string()))?;
        let output = nft_output(["list", "set", "netdev", &lease.table, "authorized_bindings"])
            .map_err(|error| FirewallError::Command(error.to_string()))?;
        if String::from_utf8_lossy(&output.stdout).contains(&tuple) {
            return Err(FirewallError::RevocationFailed(
                "element remains present".into(),
            ));
        }
        Ok(())
    }

    /// Reports whether the exact IP/MAC tuple is authorized by this DAuth table.
    pub fn is_binding_authorized(
        &self,
        lease: &EnforcementLease,
        ip: Ipv4Addr,
        mac: [u8; 6],
    ) -> Result<bool, FirewallError> {
        self.verify(lease)?;
        let output = nft_output(["list", "set", "netdev", &lease.table, "authorized_bindings"])
            .map_err(|error| FirewallError::Command(error.to_string()))?;
        Ok(String::from_utf8_lossy(&output.stdout).contains(&format!(
            "{} . {}",
            ip,
            format_mac(mac)
        )))
    }

    /// Remove only the table identified by this DAuth ownership token.
    pub fn remove(&self, lease: &EnforcementLease) -> Result<(), FirewallError> {
        let output = nft_output(["list", "table", "netdev", &lease.table])
            .map_err(|error| FirewallError::Command(error.to_string()))?;
        let text = String::from_utf8_lossy(&output.stdout);
        if !text.contains(&lease.marker) {
            return Err(FirewallError::TableCollision);
        }
        nft_input(&format!("delete table netdev {}\n", lease.table))
    }
}

fn render_table(lease: &EnforcementLease) -> String {
    let ethertype = format!("0x{:04x}", lease.ethertype.value());
    format!(
        "add table netdev {} {{ comment \"{}\"; }}\n\
         add set netdev {} authorized_bindings {{ type ipv4_addr . ether_addr; flags timeout; timeout 24h; }}\n\
         add chain netdev {} ingress {{ type filter hook ingress device \"{}\" priority -500; policy accept; }}\n\
         add rule netdev {} ingress ether type {} accept\n\
         add rule netdev {} ingress ether type arp drop\n\
         add rule netdev {} ingress ether type 0x8100 drop\n\
         add rule netdev {} ingress ether type 0x88a8 drop\n\
         add chain netdev {} egress {{ type filter hook egress device \"{}\" priority -500; policy accept; }}\n\
         add rule netdev {} egress ether type {} accept\n\
         add rule netdev {} egress ether type arp drop\n\
         add rule netdev {} egress ether type 0x8100 drop\n\
         add rule netdev {} egress ether type 0x88a8 drop\n\
         add rule netdev {} egress ether type ip ip daddr . ether daddr @authorized_bindings accept\n\
         add rule netdev {} egress ether type ip drop\n",
        lease.table, lease.marker,
        lease.table,
        lease.table, lease.interface,
        lease.table, ethertype,
        lease.table,
        lease.table,
        lease.table,
        lease.table, lease.interface,
        lease.table, ethertype,
        lease.table,
        lease.table,
        lease.table,
        lease.table,
        lease.table,
    )
}

fn verify_table(lease: &EnforcementLease, text: &str) -> Result<(), FirewallError> {
    let required = [
        lease.marker.as_str(),
        lease.interface.as_str(),
        "hook ingress",
        "hook egress",
        &format!("device \"{}\"", lease.interface),
        "authorized_bindings",
        "ip daddr . ether daddr @authorized_bindings accept",
        "ether type arp drop",
        &format!("0x{:04x} accept", lease.ethertype.value()),
        "ether type ip drop",
    ];
    if required.iter().all(|part| text.contains(part)) {
        let rules: Vec<_> = text.lines().map(str::trim).collect();
        let verdict_rules = rules
            .iter()
            .filter(|line| line.ends_with(" accept") || line.ends_with(" drop"))
            .count();
        let command_prefix = format!("add rule netdev {} ", lease.table);
        let count_spellings = |spellings: &[&str]| {
            rules
                .iter()
                .filter(|line| spellings.contains(&normalized_rule(line, &command_prefix)))
                .count()
        };
        let exact_count = |rule: &str, count| count_spellings(&[rule]) == count;
        if verdict_rules == 10
            && exact_count(
                &format!("ether type 0x{:04x} accept", lease.ethertype.value()),
                2,
            )
            && exact_count("ether type arp drop", 2)
            && count_spellings(&["ether type 0x8100 drop", "ether type 8021q drop"]) == 2
            && count_spellings(&["ether type 0x88a8 drop", "ether type 8021ad drop"]) == 2
            && exact_count("ip daddr . ether daddr @authorized_bindings accept", 1)
            && exact_count("ether type ip drop", 1)
        {
            Ok(())
        } else {
            Err(FirewallError::VerificationFailed)
        }
    } else {
        Err(FirewallError::VerificationFailed)
    }
}

fn normalized_rule<'a>(line: &'a str, command_prefix: &str) -> &'a str {
    let Some(command) = line.strip_prefix(command_prefix) else {
        return line;
    };
    command.split_once(' ').map_or(command, |(_, rule)| rule)
}

fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn nft_output<const N: usize>(args: [&str; N]) -> Result<std::process::Output, std::io::Error> {
    let output = Command::new("nft").args(args).output()?;
    if output.status.success() {
        Ok(output)
    } else {
        Err(std::io::Error::other(
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ))
    }
}

fn nft_input(script: &str) -> Result<(), FirewallError> {
    let mut child = Command::new("nft")
        .args(["--check", "-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| FirewallError::Command(error.to_string()))?;
    child
        .stdin
        .as_mut()
        .ok_or_else(|| FirewallError::Command("nft stdin unavailable".into()))?
        .write_all(script.as_bytes())
        .map_err(|error| FirewallError::Command(error.to_string()))?;
    let output = child
        .wait_with_output()
        .map_err(|error| FirewallError::Command(error.to_string()))?;
    if !output.status.success() {
        return Err(FirewallError::Command(
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ));
    }

    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| FirewallError::Command(error.to_string()))?;
    child
        .stdin
        .as_mut()
        .ok_or_else(|| FirewallError::Command("nft stdin unavailable".into()))?
        .write_all(script.as_bytes())
        .map_err(|error| FirewallError::Command(error.to_string()))?;
    let output = child
        .wait_with_output()
        .map_err(|error| FirewallError::Command(error.to_string()))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(FirewallError::Command(
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_blocks_arp_and_requires_exact_ip_mac_for_egress() {
        let interface = InterfaceIdentity {
            name: "dauth-m3-test".into(),
            index: 8123,
            ipv4: Ipv4Addr::new(10, 77, 0, 3),
            mac: [2, 0, 0, 0, 0, 3],
            was_up: true,
        };
        let lease = EnforcementLease {
            interface: interface.name.clone(),
            table: "dauth_m3_i8123".into(),
            marker: "DAUTH-M3-IPMAC:8123:0x88b5".into(),
            ethertype: EtherType::new(0x88b5).unwrap(),
        };
        let policy = render_table(&lease);
        assert!(policy.contains("ether type 0x88b5 accept"));
        assert_eq!(policy.matches("ether type arp drop").count(), 2);
        assert!(policy.contains("ip daddr . ether daddr @authorized_bindings accept"));
        assert!(policy.contains("ether type ip drop"));
        assert!(!policy.contains("flush ruleset"));
        assert!(verify_table(&lease, &policy).is_ok());
        let listed_policy = policy
            .replace("ether type 0x8100 drop", "ether type 8021q drop")
            .replace("ether type 0x88a8 drop", "ether type 8021ad drop");
        assert!(verify_table(&lease, &listed_policy).is_ok());
        assert!(verify_table(
            &lease,
            &listed_policy.replacen("ether type 8021q drop\n", "", 1)
        )
        .is_err());
        assert!(verify_table(
            &lease,
            &(policy + "add rule netdev dauth_m3_i8123 egress ether type ip accept\n")
        )
        .is_err());
    }
}
