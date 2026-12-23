use netshield_core::DomainName;
use netshield_filter::{FilterDecision, FilterEngine, FilterRule};

use crate::DnsQuery;

#[derive(Debug, Default)]
pub struct DnsFilter {
    engine: FilterEngine,
}

impl DnsFilter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_rule(&mut self, rule: FilterRule) {
        self.engine.add_rule(rule);
    }

    pub fn remove_rules(&mut self, domain: &DomainName) {
        self.engine.remove_rules(domain);
    }

    pub fn evaluate(&self, query: &DnsQuery) -> FilterDecision {
        self.engine.evaluate(&query.domain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::RecordType;
    use netshield_filter::FilterAction;

    fn create_query(domain: &str) -> DnsQuery {
        DnsQuery {
            domain: DomainName::new(domain).unwrap(),
            record_type: RecordType::A,
            id: 1234,
        }
    }

    #[test]
    fn blocks_matching_domains() {
        let mut filter = DnsFilter::new();

        filter.add_rule(FilterRule::new(
            DomainName::new("ads.example.com").unwrap(),
            FilterAction::Block,
        ));

        assert_eq!(
            filter.evaluate(&create_query("ads.example.com")),
            FilterDecision::Block
        );
    }

    #[test]
    fn allows_explicitly_allowed_domains() {
        let mut filter = DnsFilter::new();

        filter.add_rule(FilterRule::new(
            DomainName::new("example.com").unwrap(),
            FilterAction::Block,
        ));

        filter.add_rule(FilterRule::new(
            DomainName::new("shop.example.com").unwrap(),
            FilterAction::Allow,
        ));

        assert_eq!(
            filter.evaluate(&create_query("shop.example.com")),
            FilterDecision::Allow
        );
    }

    #[test]
    fn passes_unmatched_domains() {
        let filter = DnsFilter::new();

        assert_eq!(
            filter.evaluate(&create_query("example.com")),
            FilterDecision::Pass
        );
    }

    #[test]
    fn blocks_subdomains() {
        let mut filter = DnsFilter::new();

        filter.add_rule(FilterRule::new(
            DomainName::new("ads.example.com").unwrap(),
            FilterAction::Block,
        ));

        assert_eq!(
            filter.evaluate(&create_query("video.ads.example.com")),
            FilterDecision::Block
        );
    }
}
