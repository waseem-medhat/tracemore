use std::{
    collections::{HashMap, hash_map::Entry},
    net::{IpAddr, SocketAddr, UdpSocket},
    time::{self, Duration},
};

use anyhow::{Context, bail};
use etherparse::{Icmpv4Slice, Icmpv4Type, SlicedPacket, TransportSlice, icmpv4::TimeExceededCode};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::sync::mpsc;

use crate::asn;

const SND_DATA: &str = "tracemore trace route";

/// Outcome of a probe - multiple queries with a single TTL
#[derive(Default)]
pub struct Outcome {
    pub hosts: HashMap<IpAddr, HostInfo>,
    pub found_destination: bool,
}

#[derive(Default)]
pub struct HostInfo {
    pub hostname: String,
    pub durations: Vec<Duration>,
    pub asn_info: Option<String>,
}

/// Outcome of a single probe
enum ProbeOnceOutcome {
    Ttl((IpAddr, Duration)),
    FoundDestination((IpAddr, Duration)),
    NoResponse,
}

/// Core struct for probing
pub struct Tracer {
    /// Target address
    target: SocketAddr,

    /// Socket to send the probe's UDP message through
    snd_socket: UdpSocket,

    /// Socket to receive ICMP TTL messages
    ///
    /// The reason behind using a `UdpSocket` is to avoid unsafe code since the recv method on
    /// `socket2`'s ICMP socket needs a `MaybeUninit<u8>`.
    ttl_socket: UdpSocket,

    /// Buffer for ICMP messages received
    response_buf: [u8; 1024],

    /// Max TTL
    max_hops: u32,

    /// Number of queries per TTL probe
    n_queries: u8,

    /// Skip ASN info lookup
    skip_asn: bool,
}

impl Tracer {
    /// Creates a new probe that targets the given address.
    pub fn new(
        target: SocketAddr,
        max_hops: u32,
        n_queries: u8,
        skip_asn: bool,
    ) -> anyhow::Result<Self> {
        let udp_socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
            .context("couldn't create udp socket")?;

        let icmp_socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4))
            .context("couldn't create icmp socket")?;
        icmp_socket.set_read_timeout(Some(Duration::from_secs(5)))?;

        Ok(Self {
            target,
            snd_socket: udp_socket.into(),
            ttl_socket: icmp_socket.into(),
            response_buf: [0u8; 1024],
            max_hops,
            n_queries,
            skip_asn,
        })
    }

    /// Runs the tracer
    pub fn run(mut self) -> mpsc::UnboundedReceiver<anyhow::Result<Outcome>> {
        let (tx, rx) = mpsc::unbounded_channel();

        tokio::spawn(async move {
            for ttl in 1..=self.max_hops {
                if let Err(e) = self.set_ttl(ttl).context("couldn't set ttl") {
                    let _ = tx.send(Err(e));
                    return;
                }

                let outcome = self.probe(self.n_queries, self.skip_asn).await;
                let done = outcome.found_destination;

                if tx.send(Ok(outcome)).is_err() {
                    return;
                }
                if done {
                    break;
                }
            }
        });

        rx
    }

    /// Configure the TTL for probes sent by the tracer.
    fn set_ttl(&mut self, ttl: u32) -> anyhow::Result<()> {
        self.snd_socket.set_ttl(ttl).context("couldn't set ttl")
    }

    /// Probes the target N times.
    async fn probe(&mut self, n_queries: u8, skip_asn: bool) -> Outcome {
        let mut outcome = Outcome::default();

        for _ in 0..n_queries {
            let probe_once_outcome = self.probe_once();
            match &probe_once_outcome {
                Ok(ProbeOnceOutcome::FoundDestination((ip, duration))) => {
                    add_hop(&mut outcome.hosts, ip, duration, skip_asn).await;
                    outcome.found_destination = true;
                    return outcome;
                }
                Ok(ProbeOnceOutcome::Ttl((ip, duration))) => {
                    add_hop(&mut outcome.hosts, ip, duration, skip_asn).await;
                }
                _ => {}
            }
        }

        outcome
    }

    /// Probes the target once.
    fn probe_once(&mut self) -> anyhow::Result<ProbeOnceOutcome> {
        let start_time = time::Instant::now();

        self.snd_socket
            .send_to(SND_DATA.as_bytes(), self.target)
            .context("couldn't send udp packet")?;

        let Ok((len, recv_addr)) = self.ttl_socket.recv_from(&mut self.response_buf) else {
            return Ok(ProbeOnceOutcome::NoResponse);
        };

        let duration = start_time.elapsed();

        let icmp_type = parse_icmp_packet(&mut self.response_buf, len)
            .context("couldn't parse icmp packet")?
            .icmp_type();
        let got_ttl = matches!(
            icmp_type,
            Icmpv4Type::TimeExceeded(TimeExceededCode::TtlExceededInTransit)
        );

        let recv_ip = recv_addr.ip();
        let found_destination = recv_ip == self.target.ip();

        if found_destination {
            Ok(ProbeOnceOutcome::FoundDestination((recv_ip, duration)))
        } else if got_ttl {
            Ok(ProbeOnceOutcome::Ttl((recv_ip, duration)))
        } else {
            bail!("unexpected non-time exceeded message, type: {icmp_type:?}")
        }
    }
}

/// Adds a hop info to the hosts hashmap, looking up its hostname and ASN info if it's a new entry
/// in the hashmap.
async fn add_hop(
    hosts: &mut HashMap<IpAddr, HostInfo>,
    ip: &IpAddr,
    duration: &Duration,
    skip_asn: bool,
) {
    let host = match hosts.entry(*ip) {
        Entry::Occupied(e) => e.into_mut(),
        Entry::Vacant(e) => {
            let hostname = dns_lookup::lookup_addr(ip).unwrap_or(ip.to_string());
            let asn_info = if skip_asn {
                None
            } else {
                asn::lookup_dns(ip).await
            };
            e.insert(HostInfo {
                hostname,
                asn_info,
                durations: vec![],
            })
        }
    };
    host.durations.push(*duration);
}

/// Parses the received ICMP message from the buffer.
fn parse_icmp_packet(buf: &mut [u8], len: usize) -> anyhow::Result<Icmpv4Slice<'_>> {
    flip_len_field(buf, len).context("couldn't flip the len field in response buf")?;
    let resp_sliced = SlicedPacket::from_ip(&buf[..len]).context("couldn't parse response")?;
    let Some(TransportSlice::Icmpv4(icmp_packet)) = resp_sliced.transport else {
        bail!("expected an icmpv4 packet");
    };
    Ok(icmp_packet)
}

// Flips the length field in an ICMP packet buffer if on macOS. No-op in other OSs.
//
// In macOS, the len field in the IP packet header is in host byte order (little endian).
// So, make it network byte order before parsing.
fn flip_len_field(buf: &mut [u8], len: usize) -> anyhow::Result<()> {
    #[cfg(target_os = "macos")]
    {
        let len_u16: u16 = len.try_into().context("response len is not a u16")?;
        buf[2..4].copy_from_slice(&len_u16.to_be_bytes());
    }
    Ok(())
}
