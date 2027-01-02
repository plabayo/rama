use super::{
    DnsPolicy, DnsPolicyError, DnsPolicyLayer, DnsResponse, DnsRule, DnsRuleAction, DnsRules,
    allows_destination,
};
use crate::wire::{
    CompleteMessage, EdnsFlags, MessageHeader, Name, QueryBuilder, RecordData, RecordType,
    ResponseCode,
    fixtures::{binding, dns_message, question_wire, record_wire},
};
use core::{
    convert::Infallible,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::atomic::{AtomicUsize, Ordering},
};
use rama_core::{Layer, Service, ServiceInput, bytes::Bytes};
use rama_net::ip::IpFamily;

mod admission;
mod aliases;
mod context;
mod destination;
mod dynamic;
mod filtering;
mod local;

const ID: u16 = 0x1234;
const SITE: &str = "www.example";
const OWNER: &[u8] = b"\xc0\x0c";
const BLOCKED: [u8; 4] = [192, 0, 2, 8];
const ALLOWED: [u8; 4] = [192, 0, 2, 9];

fn name(s: &str) -> Name {
    Name::from_presentation(s).unwrap()
}

fn query(owner: &str, ty: RecordType) -> Bytes {
    QueryBuilder::new(ID, &name(owner), ty).encode().unwrap()
}

fn question(owner: &str, ty: RecordType) -> Vec<u8> {
    question_wire(name(owner).as_wire(), ty, 1)
}

fn record(ty: RecordType, data: &[u8]) -> Vec<u8> {
    record_wire(OWNER, ty, 1, 60, data)
}

fn response(owner: &str, ty: RecordType, answers: &[Vec<u8>]) -> Bytes {
    let mut body = question(owner, ty);
    for answer in answers {
        body.extend(answer);
    }
    dns_message(ID, 0x85a0, [1, answers.len() as u16, 0, 0], &body).into()
}

fn deny_ips() -> DnsRule {
    DnsRule::network(
        "192.0.2.8\n2001:db8:1::/48".parse().unwrap(),
        DnsRuleAction::Deny,
    )
}

fn reply(decision: DnsResponse) -> CompleteMessage {
    let DnsResponse::Reply(bytes) = decision else {
        panic!("expected a DNS reply")
    };
    let msg = CompleteMessage::parse_bytes(&bytes).unwrap();
    assert!(msg.header().is_response());
    assert_eq!(msg.header().id(), ID);
    msg
}

fn assert_refusal(decision: DnsResponse) {
    let msg = reply(decision);
    assert_eq!(msg.header().response_code(), ResponseCode::Refused);
    assert!(msg.answers().is_empty());
    assert!(!msg.header().is_authentic_data());
    assert!(!msg.header().is_authoritative());
}

/// Each exchange checks the complete question before returning a scripted
/// packet. An unexpected call (including any attempted fallback) fails.
#[derive(Default)]
struct Exchange {
    calls: AtomicUsize,
    script: Vec<Step>,
}

struct Step {
    expected: Bytes,
    reply: Bytes,
}

impl Exchange {
    fn new(script: impl IntoIterator<Item = Step>) -> Self {
        Self {
            script: script.into_iter().collect(),
            ..Self::default()
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::Relaxed)
    }
}

impl Service<ServiceInput<Bytes>> for Exchange {
    type Output = Bytes;
    type Error = Infallible;

    async fn serve(&self, input: ServiceInput<Bytes>) -> Result<Bytes, Infallible> {
        let n = self.calls.fetch_add(1, Ordering::Relaxed);
        let step = &self.script[n];
        assert_eq!(input.input, step.expected);
        Ok(step.reply.clone())
    }
}

async fn forward(policy: DnsRules, input: Bytes, answer: Bytes) -> DnsResponse {
    forward_with_layer(DnsPolicyLayer::new(policy), input, answer).await
}

async fn forward_with_layer(
    layer: DnsPolicyLayer<DnsRules>,
    input: Bytes,
    answer: Bytes,
) -> DnsResponse {
    let server = layer.layer(Exchange::new([Step {
        expected: input.clone(),
        reply: answer,
    }]));
    let decision = server.serve(ServiceInput::new(input)).await.unwrap();
    assert_eq!(server.get_ref().calls(), 1);
    decision
}

// Run with cargo test -p rama-dns policy::tests::filtering_demo
#[tokio::test]
async fn filtering_demo() {
    let policy = DnsRules::new([
        DnsRule::suffix(name("blocked.example."), DnsRuleAction::Deny),
        DnsRule::local_address(name("local.example"), Ipv4Addr::LOCALHOST.into(), 30).unwrap(),
        deny_ips(),
    ]);
    let addresses = response(
        SITE,
        RecordType::A,
        &[
            record(RecordType::A, &BLOCKED),
            record(RecordType::A, &ALLOWED),
        ],
    );
    let hints = binding(1, b"\0", &[(4, &[BLOCKED, ALLOWED].concat())]);
    let service = response(
        SITE,
        RecordType::HTTPS,
        &[record(RecordType::HTTPS, &hints)],
    );
    let control = response(
        SITE,
        RecordType::AAAA,
        &[record(RecordType::AAAA, &Ipv6Addr::LOCALHOST.octets())],
    );
    let server = DnsPolicyLayer::new(policy).layer(Exchange::new([
        Step {
            expected: query(SITE, RecordType::A),
            reply: addresses,
        },
        Step {
            expected: query(SITE, RecordType::HTTPS),
            reply: service,
        },
        Step {
            expected: query(SITE, RecordType::AAAA),
            reply: control.clone(),
        },
    ]));
    let ask = |owner: &str, ty| server.serve(ServiceInput::new(query(owner, ty)));

    assert_refusal(ask("WWW.Blocked.Example", RecordType::A).await.unwrap());
    let local = reply(ask("local.example", RecordType::A).await.unwrap());
    assert_eq!(local.answers()[0].value().ttl(), 30);
    assert_eq!(
        local.answers()[0].value().data(),
        &RecordData::A(Ipv4Addr::LOCALHOST)
    );
    assert_eq!(server.get_ref().calls(), 0);

    let result = reply(ask(SITE, RecordType::A).await.unwrap());
    assert_eq!(result.answers().len(), 1);
    assert_eq!(
        result.answers()[0].value().data(),
        &RecordData::A(ALLOWED.into())
    );
    assert_eq!(result.header().flags().bits(), 0x8180);
    assert_eq!(server.get_ref().calls(), 1);

    let result = reply(ask(SITE, RecordType::HTTPS).await.unwrap());
    let RecordData::ServiceBinding(binding) = result.answers()[0].value().data() else {
        panic!("expected an HTTPS binding")
    };
    assert_eq!(binding.ipv4_hints().unwrap(), &[Ipv4Addr::from(ALLOWED)]);

    let unchanged = reply(ask(SITE, RecordType::AAAA).await.unwrap());
    assert_eq!(unchanged.as_wire(), control.as_ref());
    assert_eq!(unchanged.as_wire().as_ptr(), control.as_ptr());
    assert_eq!(server.get_ref().calls(), 3);
}
