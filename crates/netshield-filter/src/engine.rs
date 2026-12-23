use netshield_core::DomainName;
use crate::{FilterAction, FilterDecision, FilterRule};

#[derive(Debug, Default)]
pub struct FilterEngine {
    rules: Vec<FilterRule>,
}

impl FilterEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_rule(&mut self, rule: FilterRule) {
        self.rules.push(rule);
    }

    pub fn remove_rules(&mut self, domain: &DomainName) {
        self.rules.retain(|rule| &rule.domain != domain);
    }

    pub fn evaluate(&self, domain: &DomainName) -> FilterDecision {
        let mut best_match: Option<(&FilterRule, usize)> = None;

        for rule in &self.rules {
            if !rule.matches(domain) {
                continue;
            }

            let specificity = rule.domain.as_str().len();

            match best_match {
                None => best_match = Some((rule, specificity)),
                Some((current, current_specificity)) => {
                    if specificity > current_specificity
                        || (specificity == current_specificity
                            && rule.action == FilterAction::Allow
                            && current.action == FilterAction::Block)
                    {
                        best_match = Some((rule, specificity));
                    }
                }
            }
        }

        match best_match {
            Some((rule, _)) => match rule.action {
                FilterAction::Block => FilterDecision::Block,
                FilterAction::Allow => FilterDecision::Allow,
            },
            None => FilterDecision::Pass,
        }
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FilterAction, FilterDecision, FilterRule};

    fn domain(value: &str) -> DomainName {
        DomainName::new(value).unwrap()
    }

    #[test]
    fn blocks_matching_domains() {
        let mut engine = FilterEngine::new();

        engine.add_rule(FilterRule::new(
            domain("ads.example.com"),
            FilterAction::Block,
        ));

        assert_eq!(
            engine.evaluate(&domain("ads.example.com")),
            FilterDecision::Block
        );
    }

    #[test]
    fn blocks_subdomains() {
        let mut engine = FilterEngine::new();

        engine.add_rule(FilterRule::new(
            domain("example.com"),
            FilterAction::Block,
        ));

        assert_eq!(
            engine.evaluate(&domain("ads.example.com")),
            FilterDecision::Block
        );
    }

    #[test]
    fn does_not_block_unrelated_domains() {
        let mut engine = FilterEngine::new();

        engine.add_rule(FilterRule::new(
            domain("example.com"),
            FilterAction::Block,
        ));

        assert_eq!(
            engine.evaluate(&domain("notexample.com")),
            FilterDecision::Pass
        );
    }

    #[test]
    fn allows_specific_domains_over_broad_blocks() {
        let mut engine = FilterEngine::new();

        engine.add_rule(FilterRule::new(
            domain("example.com"),
            FilterAction::Block,
        ));

        engine.add_rule(FilterRule::new(
            domain("shop.example.com"),
            FilterAction::Allow,
        ));

        assert_eq!(
            engine.evaluate(&domain("shop.example.com")),
            FilterDecision::Allow
        );
    }

    #[test]
    fn specific_blocks_override_broad_allows() {
        let mut engine = FilterEngine::new();

        engine.add_rule(FilterRule::new(
            domain("example.com"),
            FilterAction::Allow,
        ));

        engine.add_rule(FilterRule::new(
            domain("ads.example.com"),
            FilterAction::Block,
        ));

        assert_eq!(
            engine.evaluate(&domain("ads.example.com")),
            FilterDecision::Block
        );
    }

    #[test]
    fn allow_wins_equal_specificity_conflicts() {
        let mut engine = FilterEngine::new();

        engine.add_rule(FilterRule::new(
            domain("example.com"),
            FilterAction::Block,
        ));

        engine.add_rule(FilterRule::new(
            domain("example.com"),
            FilterAction::Allow,
        ));

        assert_eq!(
            engine.evaluate(&domain("example.com")),
            FilterDecision::Allow
        );
    }

    #[test]
    fn returns_pass_when_no_rules_match() {
        let engine = FilterEngine::new();

        assert_eq!(
            engine.evaluate(&domain("example.com")),
            FilterDecision::Pass
        );
    }

    #[test]
    fn removes_rules_for_a_domain() {
        let mut engine = FilterEngine::new();

        engine.add_rule(FilterRule::new(
            domain("example.com"),
            FilterAction::Block,
        ));

        engine.remove_rules(&domain("example.com"));

        assert_eq!(engine.rule_count(), 0);
        assert_eq!(
            engine.evaluate(&domain("example.com")),
            FilterDecision::Pass
        );
    }
}
