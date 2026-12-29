use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("TOML parse error: {error}{next}", error = .0, next = next_step(.0))]
    Toml(#[from] toml::de::Error),

    #[error("invalid config: {0}")]
    Invalid(String),
}

/// What to do about a setting there is none of.
fn next_step(e: &toml::de::Error) -> &'static str {
    if e.message().starts_with("unknown field") {
        "There is no such setting here. Remove the line, or correct its name or its section."
    } else {
        ""
    }
}
