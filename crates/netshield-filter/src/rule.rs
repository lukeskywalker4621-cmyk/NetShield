use netshield_core::DomainName;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterAction {
    Block,
    Allow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterDecision {
    Block,
    Allow,
    Pass,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterRule {
    pub domain: DomainName,
    pub action: FilterAction,
}

impl FilterRule {
    pub fn new(domain: DomainName, action: FilterAction) -> Self {
        Self { domain, action }
    }

    pub fn matches(&self, domain: &DomainName) -> bool {
        domain.is_subdomain_of(&self.domain)
    }
}