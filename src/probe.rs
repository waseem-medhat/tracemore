use std::{
    net::{IpAddr, SocketAddr, UdpSocket},
    time::{self, Duration},
};

use anyhow::{Context, bail};
use etherparse::{Icmpv4Slice, Icmpv4Type, SlicedPacket, TransportSlice, icmpv4::TimeExceededCode};
use socket2::{Domain, Protocol, Socket, Type};

use crate::asn;

const SND_DATA: &str = "tracemore trace route";

pub enum ProbeOutcome {
    Ttl(Hop),
    FoundDestination(Hop),
    NoResponse,
}

pub struct Hop {
    pub hostname: String,
    pub ip: IpAddr,
    pub duration: Duration,
    pub asn_info: Option<String>,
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
}

impl Tracer {
    /// Creates a new probe that targets the given address.
    pub fn new(target: SocketAddr) -> anyhow::Result<Self> {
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
        })
    }

    /// Configure the TTL for probes sent by the tracer.
    pub fn set_ttl(&mut self, ttl: u32) -> anyhow::Result<()> {
        self.snd_socket.set_ttl(ttl).context("couldn't set ttl")
    }

    /// Probes the target N times.
    pub fn probe(&mut self, n_queries: u8) -> Vec<anyhow::Result<ProbeOutcome>> {
        let mut outcomes = Vec::with_capacity(n_queries as usize);

        for _ in 0..n_queries {
            let outcome = self.probe_once();
            match &outcome {
                Ok(ProbeOutcome::FoundDestination(_)) => {
                    outcomes.push(outcome);
                    return outcomes;
                }
                Ok(ProbeOutcome::Ttl(hop)) => {
                    let already_exists = outcomes.iter().any(|o| {
                        matches!(
                            o,
                            Ok(ProbeOutcome::Ttl(previos_hop)) if previos_hop.ip == hop.ip
                        )
                    });
                    if !already_exists {
                        outcomes.push(outcome);
                    }
                }
                _ => outcomes.push(outcome),
            }
        }

        outcomes
    }

    /// Probes the target once.
    fn probe_once(&mut self) -> anyhow::Result<ProbeOutcome> {
        let start_time = time::Instant::now();

        self.snd_socket
            .send_to(SND_DATA.as_bytes(), self.target)
            .context("couldn't send udp packet")?;

        let Ok((len, recv_addr)) = self.ttl_socket.recv_from(&mut self.response_buf) else {
            return Ok(ProbeOutcome::NoResponse);
        };

        let recv_hostname = dns_lookup::lookup_addr(&recv_addr.ip())
            .context("couldn't get hostname")
            .unwrap_or(recv_addr.ip().to_string());

        let elapsed = start_time.elapsed();

        flip_len_field(&mut self.response_buf, len)
            .context("couldn't flip the len field in response buf")?;

        let icmp_type = parse_icmp_packet(&mut self.response_buf, len)
            .context("couldn't parse icmp packet")?
            .icmp_type();
        let got_ttl = matches!(
            icmp_type,
            Icmpv4Type::TimeExceeded(TimeExceededCode::TtlExceededInTransit)
        );

        let found_destination = recv_addr.ip() == self.target.ip();
        let asn_info = asn::lookup(recv_addr.ip());

        let hop = Hop {
            hostname: recv_hostname,
            ip: recv_addr.ip(),
            duration: elapsed,
            asn_info,
        };

        if found_destination {
            Ok(ProbeOutcome::FoundDestination(hop))
        } else if got_ttl {
            Ok(ProbeOutcome::Ttl(hop))
        } else {
            bail!("unexpected non-time exceeded message, type: {icmp_type:?}")
        }
    }
}

/// Parses the received ICMP message from the buffer.
fn parse_icmp_packet(buf: &mut [u8], len: usize) -> anyhow::Result<Icmpv4Slice<'_>> {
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
