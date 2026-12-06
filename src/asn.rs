use std::net::IpAddr;

use hickory_resolver::{lookup::Lookup, proto::rr::RData};

const ORIGIN_HOST: &str = "origin.asn.cymru.com";
const ASN_HOST: &str = "asn.cymru.com";

/// Looks up ASN info using Team Cymru's DNS service.
pub async fn lookup_dns(ip: &IpAddr) -> Option<String> {
    let resolver = hickory_resolver::Resolver::builder_tokio()
        .unwrap()
        .build()
        .unwrap();

    let lookup_name = if let IpAddr::V4(ipv4) = ip {
        let o = ipv4.octets();
        format!("{}.{}.{}.{}.{ORIGIN_HOST}", o[3], o[2], o[1], o[0])
    } else {
        todo!();
    };

    let lookup = resolver.txt_lookup(&lookup_name).await;
    let origin_data = lookup.ok().map(|l| unpack_txt(&l))??;

    let (asn, _) = origin_data.split_once(' ')?;
    let lookup_name = format!("AS{asn}.{ASN_HOST}");
    let lookup = resolver.txt_lookup(&lookup_name).await;

    lookup.ok().map(|l| unpack_txt(&l))?
}

/// Unpacks the (first) TXT record data from the given lookup
fn unpack_txt(lookup: &Lookup) -> Option<String> {
    let txt_data = lookup.answers().iter().find_map(|answer| {
        if let RData::TXT(txt_rec) = &answer.data {
            txt_rec.txt_data.first()
        } else {
            None
        }
    });

    txt_data.map(|data| String::from_utf8_lossy(data).to_string())
}
