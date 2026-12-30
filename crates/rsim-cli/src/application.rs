//! The model cache and the stores shared by the server transports.
//! Authorization and request-specific filters belong to each caller.
use crate::{QueryError, lifecycle::Models, scenarios::Scenarios, suites::Suites};

#[derive(Clone, Default)]
pub struct Application {
    pub models: Models,
    pub named: Option<Scenarios>,
    pub suites: Option<Suites>,
}

impl Application {
    pub fn with_store(folder: String) -> Self {
        Self {
            models: Models::with_store(folder),
            ..Self::default()
        }
    }

    /// The suites of the server.
    pub fn suites(&self) -> Result<&crate::suites::Suites, QueryError> {
        self.suites.as_ref().ok_or_else(|| {
            QueryError::new(
                crate::ErrorCode::UnknownSuite,
                "the server has no suite folder".to_string(),
            )
        })
    }

    /// True if the server has a suite folder.
    pub fn has_suites(&self) -> bool {
        self.suites.is_some()
    }

    /// The suites `names` of the server, or each suite with `None`. A
    /// server with no suite folder has no suite.
    pub fn select_suites(
        &self,
        names: Option<&[String]>,
    ) -> Result<Vec<rsim_contract::suite::SuiteFile>, QueryError> {
        match (&self.suites, names) {
            (None, None) => Ok(Vec::new()),
            (None, Some(_)) => self.suites().map(|_| Vec::new()),
            (Some(s), names) => s.select(names),
        }
    }

    pub fn scenarios(&self) -> Result<&Scenarios, QueryError> {
        self.named.as_ref().ok_or_else(|| {
            QueryError::new(
                crate::ErrorCode::UnknownScenario,
                "the server has no scenario folder".to_string(),
            )
        })
    }

    /// True if the server has a scenario folder.
    pub fn has_scenarios(&self) -> bool {
        self.named.is_some()
    }
}
