//! A small DNS client for the diagnostic commands.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
// hickory-proto needs a critical-section implementation at link time. This
// crate's `std` feature provides it.
use critical_section as _;
use hickory_proto::op::{Edns, Message, Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use serde::Serialize;

/// Long enough for a cold recursive lookup.
const TIMEOUT: Duration = Duration::from_secs(8);
const UDP_PAYLOAD: u16 = 1232;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Udp,
    Tcp,
}

impl Transport {
    pub fn label(self) -> &'static str {
        match self {
            Self::Udp => "UDP",
            Self::Tcp => "TCP",
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Answer {
    pub name: String,
    pub record_type: String,
    pub server: SocketAddr,
    pub transport: Transport,
    /// For example NOERROR, NXDOMAIN or SERVFAIL.
    pub status: String,
    /// The resolver reports that DNSSEC validation succeeded.
    pub authenticated: bool,
    pub records: Vec<AnswerRecord>,
    pub elapsed_ms: u64,
}

#[derive(Debug, Serialize)]
pub struct AnswerRecord {
    pub name: String,
    pub ttl: u32,
    pub record_type: String,
    pub data: String,
}

/// Sends one query. A truncated UDP answer is retried over TCP.
pub fn query(
    server: SocketAddr,
    name: &str,
    record_type: &str,
    transport: Transport,
) -> Result<Answer> {
    let mut qname = Name::from_ascii(name).with_context(|| format!("invalid name {name:?}"))?;
    qname.set_fqdn(true);
    let qtype: RecordType = record_type
        .to_ascii_uppercase()
        .parse()
        .with_context(|| format!("unknown record type {record_type:?}"))?;

    let mut request = Message::query();
    request.metadata.recursion_desired = true;
    // Asks the resolver to report its validation result (RFC 6840, 5.7).
    request.metadata.authentic_data = true;
    request.add_query(Query::query(qname.clone(), qtype));
    let mut edns = Edns::new();
    edns.set_max_payload(UDP_PAYLOAD);
    request.set_edns(edns);
    let bytes = request.to_vec()?;

    let started = Instant::now();
    let mut used = transport;
    let mut response = exchange(server, &bytes, transport)?;
    check_reply(&request, &response)?;
    if response.metadata.truncation && transport == Transport::Udp {
        used = Transport::Tcp;
        response = exchange(server, &bytes, used)?;
        check_reply(&request, &response)?;
    }

    Ok(Answer {
        name: qname.to_ascii(),
        record_type: qtype.to_string(),
        server,
        transport: used,
        status: status_name(response.metadata.response_code),
        authenticated: response.metadata.authentic_data,
        records: response
            .answers
            .iter()
            .map(|record| AnswerRecord {
                name: record.name.to_ascii(),
                ttl: record.ttl,
                record_type: record.record_type().to_string(),
                data: record.data.to_string(),
            })
            .collect(),
        elapsed_ms: started.elapsed().as_millis().try_into().unwrap_or(u64::MAX),
    })
}

fn check_reply(request: &Message, response: &Message) -> Result<()> {
    ensure!(
        response.metadata.id == request.metadata.id && response.queries == request.queries,
        "the reply does not match the query"
    );
    Ok(())
}

fn status_name(code: ResponseCode) -> String {
    match code {
        ResponseCode::NoError => "NOERROR".into(),
        ResponseCode::FormErr => "FORMERR".into(),
        ResponseCode::ServFail => "SERVFAIL".into(),
        ResponseCode::NXDomain => "NXDOMAIN".into(),
        ResponseCode::NotImp => "NOTIMP".into(),
        ResponseCode::Refused => "REFUSED".into(),
        other => format!("RCODE{}", u16::from(other)),
    }
}

fn exchange(server: SocketAddr, request: &[u8], transport: Transport) -> Result<Message> {
    let reply = match transport {
        Transport::Udp => exchange_udp(server, request),
        Transport::Tcp => exchange_tcp(server, request),
    }
    .with_context(|| format!("no DNS answer from {server}"))?;
    Message::from_vec(&reply).context("the server sent a malformed reply")
}

fn exchange_udp(server: SocketAddr, request: &[u8]) -> Result<Vec<u8>> {
    let local: SocketAddr = if server.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = UdpSocket::bind(local)?;
    // A connected socket drops datagrams from any other address.
    socket.connect(server)?;
    socket.set_read_timeout(Some(TIMEOUT))?;
    socket.send(request)?;
    let mut buffer = vec![0; usize::from(UDP_PAYLOAD)];
    let length = socket.recv(&mut buffer)?;
    buffer.truncate(length);
    Ok(buffer)
}

fn exchange_tcp(server: SocketAddr, request: &[u8]) -> Result<Vec<u8>> {
    let mut stream = TcpStream::connect_timeout(&server, TIMEOUT)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    let mut framed = u16::try_from(request.len())?.to_be_bytes().to_vec();
    framed.extend_from_slice(request);
    stream.write_all(&framed)?;
    let mut length = [0; 2];
    stream.read_exact(&mut length)?;
    let length = usize::from(u16::from_be_bytes(length));
    if length == 0 {
        bail!("empty reply");
    }
    let mut reply = vec![0; length];
    stream.read_exact(&mut reply)?;
    Ok(reply)
}
