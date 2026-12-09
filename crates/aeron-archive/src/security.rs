#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthOutcome {
    Authenticated(Vec<u8>),
    Challenge(Vec<u8>),
    Rejected,
}

/// Server-side session authenticator invoked during archive control connect and challenge flows.
pub trait Authenticator: Send + Sync {
    fn on_connect_request(
        &self,
        session_id: i64,
        encoded_credentials: &[u8],
        now_ms: i64,
    ) -> AuthOutcome;

    fn on_challenge_response(
        &self,
        session_id: i64,
        encoded_credentials: &[u8],
        now_ms: i64,
    ) -> AuthOutcome;
}

/// Default authenticator that accepts all connections without challenge.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultAuthenticator;

impl Authenticator for DefaultAuthenticator {
    fn on_connect_request(
        &self,
        _session_id: i64,
        encoded_credentials: &[u8],
        _now_ms: i64,
    ) -> AuthOutcome {
        AuthOutcome::Authenticated(encoded_credentials.to_vec())
    }

    fn on_challenge_response(
        &self,
        _session_id: i64,
        encoded_credentials: &[u8],
        _now_ms: i64,
    ) -> AuthOutcome {
        AuthOutcome::Authenticated(encoded_credentials.to_vec())
    }
}

/// Challenge-response authenticator verifying an initial token, issuing a challenge,
/// and validating the response token.
#[derive(Debug, Clone)]
pub struct ChallengeAuthenticator {
    expected_connect_credentials: Vec<u8>,
    challenge_bytes: Vec<u8>,
    expected_response_credentials: Vec<u8>,
}

impl ChallengeAuthenticator {
    pub fn new(
        expected_connect_credentials: impl Into<Vec<u8>>,
        challenge_bytes: impl Into<Vec<u8>>,
        expected_response_credentials: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            expected_connect_credentials: expected_connect_credentials.into(),
            challenge_bytes: challenge_bytes.into(),
            expected_response_credentials: expected_response_credentials.into(),
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    let len = a.len().max(b.len());
    for i in 0..len {
        let ab = *a.get(i).unwrap_or(&0);
        let bb = *b.get(i).unwrap_or(&0);
        diff |= (ab ^ bb) as usize;
    }
    std::hint::black_box(diff) == 0
}

impl Authenticator for ChallengeAuthenticator {
    fn on_connect_request(
        &self,
        _session_id: i64,
        encoded_credentials: &[u8],
        _now_ms: i64,
    ) -> AuthOutcome {
        if constant_time_eq(encoded_credentials, &self.expected_connect_credentials) {
            AuthOutcome::Challenge(self.challenge_bytes.clone())
        } else {
            AuthOutcome::Rejected
        }
    }

    fn on_challenge_response(
        &self,
        _session_id: i64,
        encoded_credentials: &[u8],
        _now_ms: i64,
    ) -> AuthOutcome {
        if constant_time_eq(encoded_credentials, &self.expected_response_credentials) {
            AuthOutcome::Authenticated(encoded_credentials.to_vec())
        } else {
            AuthOutcome::Rejected
        }
    }
}

/// Client-side supplier of initial credentials and challenge responses.
pub trait CredentialsSupplier: Send + Sync {
    fn encoded_credentials(&self) -> Vec<u8>;
    fn on_challenge(&self, encoded_challenge: &[u8]) -> Vec<u8>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NullCredentialsSupplier;

impl CredentialsSupplier for NullCredentialsSupplier {
    fn encoded_credentials(&self) -> Vec<u8> {
        Vec::new()
    }

    fn on_challenge(&self, _encoded_challenge: &[u8]) -> Vec<u8> {
        Vec::new()
    }
}

#[derive(Debug, Clone)]
pub struct StaticCredentialsSupplier {
    initial: Vec<u8>,
    challenge_response: Vec<u8>,
}

impl StaticCredentialsSupplier {
    pub fn new(initial: impl Into<Vec<u8>>, challenge_response: impl Into<Vec<u8>>) -> Self {
        Self {
            initial: initial.into(),
            challenge_response: challenge_response.into(),
        }
    }
}

impl CredentialsSupplier for StaticCredentialsSupplier {
    fn encoded_credentials(&self) -> Vec<u8> {
        self.initial.clone()
    }

    fn on_challenge(&self, _encoded_challenge: &[u8]) -> Vec<u8> {
        self.challenge_response.clone()
    }
}

/// Server-side authorisation check executed on each control protocol action.
pub trait AuthorisationService: Send + Sync {
    fn is_authorised(&self, protocol_id: i32, action_id: u16, encoded_principal: &[u8]) -> bool;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct AllowAllAuthorisationService;

impl AuthorisationService for AllowAllAuthorisationService {
    #[inline]
    fn is_authorised(&self, _protocol_id: i32, _action_id: u16, _encoded_principal: &[u8]) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenge_authenticator_uses_constant_time_compare() {
        assert!(constant_time_eq(b"secret-tok", b"secret-tok"));
        assert!(!constant_time_eq(b"secret-tok", b"secret-tol"));
        assert!(!constant_time_eq(b"secret-tok", b"secret-tok2"));
        assert!(!constant_time_eq(b"", b"a"));

        let auth = ChallengeAuthenticator::new(b"init", b"chal", b"resp");
        assert_eq!(
            auth.on_connect_request(1, b"init", 0),
            AuthOutcome::Challenge(b"chal".to_vec())
        );
        assert_eq!(auth.on_connect_request(1, b"bad!", 0), AuthOutcome::Rejected);
        assert_eq!(
            auth.on_challenge_response(1, b"resp", 0),
            AuthOutcome::Authenticated(b"resp".to_vec())
        );
        assert_eq!(
            auth.on_challenge_response(1, b"resp2", 0),
            AuthOutcome::Rejected
        );
    }
}
