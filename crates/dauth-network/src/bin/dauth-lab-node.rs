#[cfg(target_os = "linux")]
mod linux {
    use std::fs;
    use std::net::{Ipv4Addr, UdpSocket};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use dauth_credentials::{
        AuthorityKeypair, Binding, Credential, HostKeypair, LeaseId, TrustPolicy,
    };
    use dauth_network::{ProtectedInterface, ETHERTYPE_DAUTH_DEFAULT};

    static RUNNING: AtomicBool = AtomicBool::new(true);

    extern "C" fn request_shutdown(_: libc::c_int) {
        RUNNING.store(false, Ordering::SeqCst);
    }

    pub fn main() -> Result<(), Box<dyn std::error::Error>> {
        let args: Vec<String> = std::env::args().collect();
        match args.get(1).map(String::as_str) {
            Some("responder") if args.len() == 5 || args.len() == 6 => responder(
                &args[2],
                &args[3],
                &args[4],
                args.get(5).map_or(Ok(3600), |value| value.parse())?,
            ),
            Some("requester") if args.len() == 6 => {
                requester(&args[2], &args[3], &args[4], &args[5])
            }
            _ => Err("usage: dauth-lab-node responder IFACE IPV4 AUTHORITY_PUBLIC_FILE\n       dauth-lab-node requester IFACE LOCAL_IPV4 TARGET_IPV4 AUTHORITY_PUBLIC_FILE".into()),
        }
    }

    fn responder(
        interface: &str,
        ip: &str,
        authority_file: &str,
        lifetime: u64,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let ip: Ipv4Addr = ip.parse()?;
        let protected = ProtectedInterface::activate(interface, ip, ETHERTYPE_DAUTH_DEFAULT)?;
        let authority = AuthorityKeypair::generate();
        let trust = TrustPolicy::ed25519([authority.public_key_bytes()])?;
        let host = HostKeypair::generate();
        let now = unix_time()?;
        let credential = Credential::issue(
            Binding {
                ipv4: ip.octets(),
                mac: protected.identity().mac,
                host_public_key: host.public_key(),
                generation: 1,
                lease_id: LeaseId([0xA3; 16]),
                expiry: now.checked_add(lifetime).ok_or("expiry overflow")?,
            },
            &authority,
        );
        fs::write(authority_file, hex(&authority.public_key_bytes()))?;
        unsafe {
            let shutdown_handler = request_shutdown as *const () as libc::sighandler_t;
            libc::signal(libc::SIGINT, shutdown_handler);
            libc::signal(libc::SIGTERM, shutdown_handler);
        }
        let udp_ip = ip;
        thread::spawn(move || {
            let Ok(socket) = UdpSocket::bind((udp_ip, 17777)) else {
                return;
            };
            let _ = socket.set_read_timeout(Some(Duration::from_secs(1)));
            let mut buffer = [0; 128];
            while RUNNING.load(Ordering::SeqCst) {
                if let Ok((length, _)) = socket.recv_from(&mut buffer) {
                    println!(
                        "application received: {}",
                        String::from_utf8_lossy(&buffer[..length])
                    );
                }
            }
        });
        println!("protected interface active: {interface} {ip}");
        println!("authority public key written; responder listening");
        while RUNNING.load(Ordering::SeqCst) {
            match protected.receive(Duration::from_secs(1)) {
                Ok(Some(frame)) => match protected.respond_to_frame(
                    &frame,
                    &credential,
                    &host,
                    &trust,
                    unix_time()?,
                ) {
                    Ok(()) => println!("request validated; signed response sent"),
                    Err(error) => eprintln!("request rejected: {error}"),
                },
                Ok(None) => {}
                Err(error) => eprintln!("receive error: {error}"),
            }
        }
        protected.shutdown()?;
        println!("shutdown complete: interface down, DAuth policy retained");
        Ok(())
    }

    fn requester(
        interface: &str,
        local_ip: &str,
        target_ip: &str,
        authority_file: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let local_ip: Ipv4Addr = local_ip.parse()?;
        let target_ip: Ipv4Addr = target_ip.parse()?;
        let public_key: [u8; 32] = decode_key(&fs::read_to_string(authority_file)?)?;
        let trust = TrustPolicy::ed25519([public_key])?;
        let protected = ProtectedInterface::activate(interface, local_ip, ETHERTYPE_DAUTH_DEFAULT)?;
        let probe = UdpSocket::bind((local_ip, 0))?;
        probe.send_to(b"DAUTH-PREAUTH", (target_ip, 17777))?;
        println!("pre-auth application probe sent; firewall should block it");
        let now = unix_time()?;
        protected.send_request(target_ip, now, 10)?;
        println!("request registered and broadcast for {target_ip}");
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if let Some(frame) = protected.receive(remaining.min(Duration::from_millis(500)))? {
                match protected.accept_response(&frame, &trust, unix_time()?) {
                    Ok(verified) => {
                        let mac = verified.responder_mac();
                        println!("credential and host proof verified; nonce consumed");
                        println!("neighbor installed and authorized: {} {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                            Ipv4Addr::from(verified.responder_ip()), mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
                        probe.send_to(b"DAUTH-AUTHORIZED", (target_ip, 17777))?;
                        println!("post-auth application probe sent");
                        return Ok(());
                    }
                    Err(error) => eprintln!("response rejected: {error}"),
                }
            }
        }
        Err("DAuth response timed out; ordinary ARP fallback was not attempted".into())
    }

    fn unix_time() -> Result<u64, Box<dyn std::error::Error>> {
        Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn decode_key(text: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
        let text = text.trim();
        if text.len() != 64 {
            return Err("authority key file must contain 64 hexadecimal characters".into());
        }
        let mut key = [0; 32];
        for (index, pair) in text.as_bytes().chunks_exact(2).enumerate() {
            let pair = std::str::from_utf8(pair)?;
            key[index] = u8::from_str_radix(pair, 16)?;
        }
        Ok(key)
    }
}

#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    linux::main()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("dauth-lab-node requires Linux");
    std::process::exit(1);
}
