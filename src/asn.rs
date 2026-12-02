use std::net::IpAddr;

use hickory_resolver::{
    net::{DnsError, NetError},
    proto::rr::RData,
};

use crate::printer;

const HOST: &str = "origin.asn.cymru.com";

/// Looks up ASN info using Team Cymru's DNS service.
pub async fn lookup_dns(ip: &IpAddr) -> Option<String> {
    let resolver = hickory_resolver::Resolver::builder_tokio()
        .unwrap()
        .build()
        .unwrap();

    let lookup_name = if let IpAddr::V4(ipv4) = ip {
        let o = ipv4.octets();
        format!("{}.{}.{}.{}.{HOST}", o[3], o[2], o[1], o[0])
    } else {
        todo!();
    };

    let lookup = resolver.txt_lookup(&lookup_name).await;
    match lookup {
        Err(NetError::Dns(DnsError::NoRecordsFound(_))) => return None,
        Err(e) => {
            let _ = printer::print_error(&format!("ASN lookup error: {e}"));
        }
        Ok(l) => {
            for answer in l.answers() {
                if let RData::TXT(txt_rec) = &answer.data {
                    let txt_data = &txt_rec.txt_data[0];
                    return Some(String::from_utf8_lossy(txt_data).into_owned());
                }
            }
        }
    }

    None
}
