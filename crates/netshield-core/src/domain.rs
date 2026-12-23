use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DomainName(String);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainNameError {
    Empty,
    InvalidCharacters,
    InvalidLabel,
    TooLong,
}

impl DomainName {
    pub fn new(value: &str) -> Result<Self, DomainNameError> {
        if value.ends_with("..") {
            return Err(DomainNameError::InvalidLabel);
        }

        let value = value.strip_suffix('.').unwrap_or(value);

        if value.is_empty() {
            return Err(DomainNameError::Empty);
        }

        if value.len() > 253 {
            return Err(DomainNameError::TooLong);
        }

        if !value.is_ascii() {
            return Err(DomainNameError::InvalidCharacters);
        }

        let normalized = value.to_ascii_lowercase();

        for label in normalized.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(DomainNameError::InvalidLabel);
            }

            if label.starts_with('-') || label.ends_with('-') {
                return Err(DomainNameError::InvalidLabel);
            }

            if !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            {
                return Err(DomainNameError::InvalidCharacters);
            }
        }

        Ok(Self(normalized))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_subdomain_of(&self, other: &DomainName) -> bool {
    self.0 == other.0
        || self.0.strip_suffix(&format!(".{}", other.0)).is_some()
}
}

impl FromStr for DomainName {
    type Err = DomainNameError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

impl fmt::Display for DomainName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_domain_names() {
        let domain = DomainName::new("EXAMPLE.COM.").unwrap();

        assert_eq!(domain.as_str(), "example.com");
        assert_eq!(domain.to_string(), "example.com");
    }

    #[test]
    fn parses_domain_names() {
        let domain: DomainName = "example.com".parse().unwrap();

        assert_eq!(domain.as_str(), "example.com");
    }

    #[test]
    fn accepts_valid_labels() {
        assert!(DomainName::new("sub.example.com").is_ok());
        assert!(DomainName::new("example123.com").is_ok());
        assert!(DomainName::new("my-domain.com").is_ok());
        assert!(DomainName::new("localhost").is_ok());
    }

    #[test]
    fn rejects_empty_domains() {
        assert_eq!(DomainName::new("").unwrap_err(), DomainNameError::Empty);
        assert_eq!(DomainName::new(".").unwrap_err(), DomainNameError::Empty);
    }

    #[test]
    fn rejects_invalid_labels() {
        assert_eq!(
            DomainName::new("example..com").unwrap_err(),
            DomainNameError::InvalidLabel
        );

        assert_eq!(
            DomainName::new("-example.com").unwrap_err(),
            DomainNameError::InvalidLabel
        );

        assert_eq!(
            DomainName::new("example-.com").unwrap_err(),
            DomainNameError::InvalidLabel
        );

        assert_eq!(
            DomainName::new("example.com..").unwrap_err(),
            DomainNameError::InvalidLabel
        );
    }

    #[test]
    fn rejects_invalid_characters() {
        assert_eq!(
            DomainName::new("example_domain.com").unwrap_err(),
            DomainNameError::InvalidCharacters
        );

        assert_eq!(
            DomainName::new("exämple.com").unwrap_err(),
            DomainNameError::InvalidCharacters
        );
    }

    #[test]
    fn rejects_labels_over_63_characters() {
        let domain = format!("{}.com", "a".repeat(64));

        assert_eq!(
            DomainName::new(&domain).unwrap_err(),
            DomainNameError::InvalidLabel
        );
    }

    #[test]
    fn rejects_domains_over_253_characters() {
        let domain = "a".repeat(254);

        assert_eq!(
            DomainName::new(&domain).unwrap_err(),
            DomainNameError::TooLong
        );
    }

    #[test]
    fn matches_subdomains() {
        let parent = DomainName::new("example.com").unwrap();
        let child = DomainName::new("ads.example.com").unwrap();
        let unrelated = DomainName::new("notexample.com").unwrap();

        assert!(child.is_subdomain_of(&parent));
        assert!(parent.is_subdomain_of(&parent));
        assert!(!unrelated.is_subdomain_of(&parent));
    }

    #[test]
    fn matches_deeply_nested_subdomains() {
        let parent = DomainName::new("example.com").unwrap();
        let child = DomainName::new("tracking.ads.example.com").unwrap();

        assert!(child.is_subdomain_of(&parent));
    }
}
