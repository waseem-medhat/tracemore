use std::{
    mem::MaybeUninit,
    net::{IpAddr, SocketAddr},
    time::{self, Duration},
};

use anyhow::{Context, anyhow, bail};
use socket2::{Domain, Protocol, Socket, Type};

const DEFAULT_PACKET: &str = "codingchallenges.fyi trace route";

pub enum ProbeOutcome {
    Ttl(String, IpAddr, Duration),
    FoundDestination(String, IpAddr, Duration),
    NoResponse,
}

pub struct Probe {
    /// Target address.
    target: SocketAddr,

    /// UDP socket to send messages through.
    udp_socket: Socket,

    /// Socket to receive ICMP TTL messages.
    ttl_socket: Socket,

    /// Buffer for ICMP messages received.
    response_buf: [MaybeUninit<u8>; 1024],
}

impl Probe {
    pub fn new(target: SocketAddr) -> anyhow::Result<Self> {
        let udp_socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
            .context("couldn't create udp socket")?;

        let ttl_socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4))
            .context("couldn't bind icmp socket")?;
        ttl_socket.set_read_timeout(Some(Duration::from_secs(5)))?;

        Ok(Self {
            target,
            udp_socket,
            ttl_socket,
            response_buf: [MaybeUninit::<u8>::uninit(); 1024],
        })
    }

    pub fn send(&mut self, ttl: u32) -> anyhow::Result<ProbeOutcome> {
        self.udp_socket
            .set_ttl_v4(ttl)
            .context("couldn't set ttl")?;

        let start_time = time::Instant::now();
        self.udp_socket
            .send_to(DEFAULT_PACKET.as_bytes(), &self.target.into())
            .context("couldn't send udp packet")?;

        let Ok((len, addr)) = self.ttl_socket.recv_from(&mut self.response_buf) else {
            return Ok(ProbeOutcome::NoResponse);
        };

        let recv_addr = addr
            .as_socket()
            .ok_or(anyhow!("couldn't convert received addr to socket addr"))?;
        let recv_hostname = dns_lookup::lookup_addr(&recv_addr.ip())
            .context("couldn't get hostname")
            .unwrap_or(recv_addr.ip().to_string());

        // The OS initialized the first `len` bytes.
        let response: &[u8] =
            unsafe { std::slice::from_raw_parts(self.response_buf.as_ptr().cast::<u8>(), len) };

        let elapsed = start_time.elapsed();

        // TODO: more robust?
        let got_ttl = response[20] == 11 && response[21] == 0;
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
                response[20],
                response[21]
            )
        }
    }
}
