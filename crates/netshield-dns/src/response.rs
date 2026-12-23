use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::Name;

use crate::DnsQuery;

#[derive(Debug)]
pub enum DnsResponseError {
    InvalidDomainName,
    EncodingFailed,
}

pub fn create_nxdomain_response(
    query: &DnsQuery,
) -> Result<Vec<u8>, DnsResponseError> {
    let name = Name::from_ascii(query.domain.as_str())
        .map_err(|_| DnsResponseError::InvalidDomainName)?;

    let mut response = Message::new(
        query.id,
        MessageType::Response,
        OpCode::Query,
    );

    response.add_query(Query::query(name, query.record_type));
    response.set_response_code(ResponseCode::NXDomain);

    response
        .to_vec()
        .map_err(|_| DnsResponseError::EncodingFailed)
}
