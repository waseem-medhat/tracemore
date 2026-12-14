use std::net::IpAddr;

use hickory_resolver::{lookup::Lookup, proto::rr::RData};
use serde::Serialize;

const ORIGIN_HOST: &str = "origin.asn.cymru.com";
const ASN_HOST: &str = "asn.cymru.com";

/// ASN lookup info
#[derive(Default, Clone, Serialize)]
pub struct AsnInfo {
    pub name: String,
    pub country: String,
}

/// Looks up ASN info using Team Cymru's DNS service.
pub async fn lookup_dns(ip: &IpAddr) -> Option<AsnInfo> {
    let resolver = hickory_resolver::Resolver::builder_tokio()
        .ok()?
        .build()
        .ok()?;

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

    // Format:
    // ASN | Country | Registry | Allocation Date | AS Name
    let asn_str = lookup.ok().map(|l| unpack_txt(&l))??;
    let mut asn_split = asn_str.split('|');
    let Some(country) = asn_split.nth(1).map(|s| s.trim().to_owned()) else {
        return None;
    };
    let Some(name) = asn_split.nth(2).map(|s| s.trim().to_owned()) else {
        return None;
    };

    Some(AsnInfo { name, country })
}

/// Unpacks the (first) TXT record data from the given lookup
fn unpack_txt(lookup: &Lookup) -> Option<String> {
    let txt_data = lookup
        .answers()
        .iter()
        .find_map(|answer| match &answer.data {
            RData::TXT(txt_rec) => txt_rec.txt_data.first(),
            _ => None,
        });

    txt_data.map(|data| String::from_utf8_lossy(data).to_string())
}
