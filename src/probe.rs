use std::{
    net::{IpAddr, SocketAddr, UdpSocket},
    time::{self, Duration},
};

use anyhow::{Context, bail};
use etherparse::{Icmpv4Slice, Icmpv4Type, SlicedPacket, TransportSlice, icmpv4::TimeExceededCode};
use socket2::{Domain, Protocol, Socket, Type};

use crate::asn_lookup;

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
    pub asn_info: String,
}

pub struct Probe {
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

impl Probe {
    /// Creates a new probe that targets the given address.
    pub fn new(target: SocketAddr) -> anyhow::Result<Self> {
        let udp_socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
            .context("couldn't create udp socket")?;

        let icmp_socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4))
            .context("couldn't bind icmp socket")?;
        icmp_socket.set_read_timeout(Some(Duration::from_secs(5)))?;

        Ok(Self {
            target,
            snd_socket: udp_socket.into(),
            ttl_socket: icmp_socket.into(),
            response_buf: [0u8; 1024],
        })
    }

    pub fn run(
        &mut self,
        ttl: u32,
        n_queries: u8,
    ) -> anyhow::Result<Vec<anyhow::Result<ProbeOutcome>>> {
        self.snd_socket.set_ttl(ttl).context("couldn't set ttl")?;
        let mut outcomes = Vec::with_capacity(n_queries as usize);

        for _ in 0..n_queries {
            let outcome = self.probe_once();
            match &outcome {
                Ok(ProbeOutcome::FoundDestination(_)) => {
                    outcomes.push(outcome);
                    return Ok(outcomes);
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

        Ok(outcomes)
    }

    /// Runs the probe using the given TTL.
    pub fn probe_once(&mut self) -> anyhow::Result<ProbeOutcome> {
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

        let icmp_type = self
            .parse_icmp_packet(len)
            .context("couldn't parse icmp packet")?
            .icmp_type();
        let got_ttl = matches!(
            icmp_type,
            Icmpv4Type::TimeExceeded(TimeExceededCode::TtlExceededInTransit)
        );

        let found_destination = recv_addr.ip() == self.target.ip();
        let asn_info =
            asn_lookup::lookup(recv_addr.ip()).unwrap_or(String::from("[No ASN info]\n"));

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
            bail!(
                "unexpected non-time exceeded message, type: {}, code: {}",
                self.response_buf[20],
                self.response_buf[21]
            )
        }
    }

    /// Parses the received ICMP message from the buffer.
    fn parse_icmp_packet(&mut self, len: usize) -> anyhow::Result<Icmpv4Slice<'_>> {
        // In macOS, the len field in the IP packet header is in host byte order (little endian).
        // So, make it network byte order before parsing.
        #[cfg(target_os = "macos")]
        {
            let len_u16: u16 = len.try_into().context("response len is not a u16")?;
            self.response_buf[2..4].copy_from_slice(&len_u16.to_be_bytes());
        }

        let resp_sliced =
            SlicedPacket::from_ip(&self.response_buf[..len]).context("couldn't parse response")?;
        let Some(TransportSlice::Icmpv4(icmp_packet)) = resp_sliced.transport else {
            bail!("expected an icmpv4 packet");
        };

        Ok(icmp_packet)
    }
}
