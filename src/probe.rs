use std::{
    net::{IpAddr, SocketAddr, UdpSocket},
    time::{self, Duration},
};

use anyhow::{Context, bail};
use socket2::{Domain, Protocol, Socket, Type};

const DEFAULT_PACKET: &str = "tracemore trace route";

pub enum ProbeOutcome {
    Ttl(String, IpAddr, Duration),
    FoundDestination(String, IpAddr, Duration),
    NoResponse,
}

pub struct Probe {
    /// Target address.
    target: SocketAddr,

    /// Socket to send the probe's UDP message through.
    snd_socket: UdpSocket,

    /// Socket to receive ICMP TTL messages.
    ///
    /// The reason behind using a `UdpSocket` is to avoid unsafe code since the recv method on
    /// `socket2`'s ICMP socket needs a `MaybeUninit<u8>`
    ttl_socket: UdpSocket,

    /// Buffer for ICMP messages received.
    response_buf: [u8; 1024],
}

impl Probe {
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

    pub fn send(&mut self, ttl: u32) -> anyhow::Result<ProbeOutcome> {
        self.snd_socket.set_ttl(ttl).context("couldn't set ttl")?;

        let start_time = time::Instant::now();
        self.snd_socket
            .send_to(DEFAULT_PACKET.as_bytes(), self.target)
            .context("couldn't send udp packet")?;

        let Ok((_len, recv_addr)) = self.ttl_socket.recv_from(&mut self.response_buf) else {
            return Ok(ProbeOutcome::NoResponse);
        };

        let recv_hostname = dns_lookup::lookup_addr(&recv_addr.ip())
            .context("couldn't get hostname")
            .unwrap_or(recv_addr.ip().to_string());

        let elapsed = start_time.elapsed();

        // TODO: more robust?
        let got_ttl = self.response_buf[20] == 11 && self.response_buf[21] == 0;
        let found_destination = recv_addr.ip() == self.target.ip();

        if found_destination {
            Ok(ProbeOutcome::FoundDestination(
                recv_hostname,
                recv_addr.ip(),
                elapsed,
            ))
        } else if got_ttl {
            Ok(ProbeOutcome::Ttl(recv_hostname, recv_addr.ip(), elapsed))
        } else {
            bail!(
                "unexpected non-time exceeded message, type: {}, code: {}",
                self.response_buf[20],
                self.response_buf[21]
            )
        }
    }
}
