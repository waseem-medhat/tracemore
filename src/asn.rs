use std::{
    io::{Read, Write},
    net::{IpAddr, TcpStream},
};

const HOST: &str = "whois.cymru.com";

/// Looks up ASN info using Team Cymru's WHOIS server.
pub fn lookup(ip: &IpAddr) -> Option<String> {
    let message = format!(" -f -c -x {ip}\r\n");
    let mut stream = TcpStream::connect((HOST, 43)).ok()?;
    let mut response_str = String::new();

    stream.write_all(message.as_bytes()).ok()?;
    stream.read_to_string(&mut response_str).ok()?;

    let end = response_str.trim().len();
    response_str.truncate(end);

    if response_str.contains("NA") {
        None
    } else {
        Some(response_str)
    }
}
