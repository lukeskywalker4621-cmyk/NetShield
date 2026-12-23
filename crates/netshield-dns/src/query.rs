
use hickory_proto::op::Message;
use hickory_proto::rr::RecordType;
use netshield_core::{DomainName, DomainNameError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuery {
    pub domain: DomainName,
    pub record_type: RecordType,
    pub id: u16,
}

#[derive(Debug)]
pub enum DnsQueryError {
    InvalidPacket,
    NotAQuery,
    UnsupportedOpcode,
    MissingQuestion,
    MultipleQuestions,
    UnsupportedRecordType,
    InvalidDomain(DomainNameError),
}

impl DnsQuery {
    pub fn parse(packet: &[u8]) -> Result<Self, DnsQueryError> {
        let message = Message::from_vec(packet)
            .map_err(|_| DnsQueryError::InvalidPacket)?;

        if message.message_type != hickory_proto::op::MessageType::Query {
            return Err(DnsQueryError::NotAQuery);
        }

        if message.op_code != hickory_proto::op::OpCode::Query {
            return Err(DnsQueryError::UnsupportedOpcode);
        }

        if message.queries.is_empty() {
            return Err(DnsQueryError::MissingQuestion);
        }

        if message.queries.len() != 1 {
            return Err(DnsQueryError::MultipleQuestions);
        }

        let question = &message.queries[0];
        let record_type = question.query_type();

        if !matches!(
            record_type,
            RecordType::A | RecordType::AAAA | RecordType::HTTPS | RecordType::SVCB
        ) {
            return Err(DnsQueryError::UnsupportedRecordType);
        }

        let domain = DomainName::new(&question.name().to_utf8())
            .map_err(DnsQueryError::InvalidDomain)?;

        Ok(Self {
            domain,
            record_type,
            id: message.id,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{MessageType, OpCode, Query};
    use hickory_proto::rr::Name;

    fn create_packet(
    domain: &str,
    record_type: RecordType,
    id: u16,
) -> Vec<u8> {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);

    message.add_query(Query::query(
        Name::from_ascii(domain).unwrap(),
        record_type,
    ));

    message.to_vec().unwrap()
}

    #[test]
    fn parses_a_record_query() {
        let packet = create_packet("example.com", RecordType::A, 1234);
        let query = DnsQuery::parse(&packet).unwrap();

        assert_eq!(query.domain.as_str(), "example.com");
        assert_eq!(query.record_type, RecordType::A);
        assert_eq!(query.id, 1234);
    }

    #[test]
    fn parses_aaaa_record_query() {
        let packet = create_packet("example.com", RecordType::AAAA, 5678);
        let query = DnsQuery::parse(&packet).unwrap();

        assert_eq!(query.record_type, RecordType::AAAA);
        assert_eq!(query.id, 5678);
    }

    #[test]
    fn normalizes_domain_names() {
        let packet = create_packet("EXAMPLE.COM", RecordType::A, 100);
        let query = DnsQuery::parse(&packet).unwrap();

        assert_eq!(query.domain.as_str(), "example.com");
    }

    #[test]
    fn rejects_invalid_packets() {
        assert!(matches!(
            DnsQuery::parse(&[]),
            Err(DnsQueryError::InvalidPacket)
        ));
    }

    #[test]
    fn rejects_unsupported_record_types() {
        let packet = create_packet("example.com", RecordType::MX, 100);

        assert!(matches!(
            DnsQuery::parse(&packet),
            Err(DnsQueryError::UnsupportedRecordType)
        ));
    }

    #[test]
    fn rejects_queries_without_questions() {
        let message = Message::new(100, MessageType::Query, OpCode::Query);
        let packet = message.to_vec().unwrap();

        assert!(matches!(
            DnsQuery::parse(&packet),
            Err(DnsQueryError::MissingQuestion)
        ));
    }

    #[test]
    fn rejects_multiple_questions() {
        let mut message = Message::new(100, MessageType::Query, OpCode::Query);

        message
            .add_query(Query::query(
                Name::from_ascii("example.com").unwrap(),
                RecordType::A,
            ))
            .add_query(Query::query(
                Name::from_ascii("example.org").unwrap(),
                RecordType::A,
            ));

        let packet = message.to_vec().unwrap();

        assert!(matches!(
            DnsQuery::parse(&packet),
            Err(DnsQueryError::MultipleQuestions)
        ));
    }

    #[test]
    fn rejects_dns_responses() {
        let message = Message::new(100, MessageType::Response, OpCode::Query);
        let packet = message.to_vec().unwrap();

        assert!(matches!(
            DnsQuery::parse(&packet),
            Err(DnsQueryError::NotAQuery)
        ));
    }
}
