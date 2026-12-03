use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use haruka_pipeline::{ApiTokenConfig, AuthConfig};
use haruka_rules::write_file_atomic;
use hmac::{Hmac, Mac};
use http::{HeaderMap, header};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::RwLock;

use crate::error::{ApiError, ApiResult};

type HmacSha256 = Hmac<Sha256>;

pub const SESSION_COOKIE_NAME: &str = "haruka_session";
pub const API_TOKEN_PREFIX: &str = "hk_live_";

pub(crate) fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Permission level required by an API route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequiredAccess {
    Admin,
    Read,
    Write,
    CacheRead,
    CacheMutate,
}

/// Authenticated caller identity extracted from Cookie, Bearer header, or WS query token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Principal {
    Admin {
        username: String,
    },
    Token {
        id: String,
        name: String,
        scopes: Vec<String>,
    },
}

impl Principal {
    pub fn authorizes(&self, required: RequiredAccess) -> bool {
        match self {
            Self::Admin { .. } => true,
            Self::Token { scopes, .. } => {
                let has = |s: &str| scopes.iter().any(|x| x == s);
                match required {
                    RequiredAccess::Admin => false,
                    RequiredAccess::Read => has("read"),
                    RequiredAccess::Write => has("write"),
                    RequiredAccess::CacheRead => has("read") || has("cache"),
                    RequiredAccess::CacheMutate => has("cache"),
                }
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JwtHeader {
    alg: String,
    typ: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JwtClaims {
    sub: String,
    iat: u64,
    exp: u64,
    jti: String,
}

/// Sanitized API token metadata (never includes `token_hash`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiTokenView {
    pub id: String,
    pub name: String,
    pub scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<u64>,
}

impl From<&ApiTokenConfig> for ApiTokenView {
    fn from(cfg: &ApiTokenConfig) -> Self {
        Self {
            id: cfg.id.clone(),
            name: cfg.name.clone(),
            scopes: cfg.scopes.clone(),
            expires_at_unix: cfg.expires_at_unix,
        }
    }
}

/// Manages admin Argon2id credentials, HS256 JWT sessions, and SHA-256 static API tokens,
/// backed by atomic `auth.json` persistence when a path is provided.
pub struct AuthManager {
    auth_path: Option<PathBuf>,
    state: RwLock<AuthConfig>,
}

impl AuthManager {
    /// Load `auth.json` if present, otherwise seed from `fallback` (or default uninitialized state).
    pub fn load_or_init(auth_path: Option<PathBuf>, fallback: AuthConfig) -> ApiResult<Self> {
        let initial = if let Some(ref path) = auth_path
            && path.exists()
        {
            let raw = std::fs::read_to_string(path).map_err(|e| {
                ApiError::Internal(format!("failed to read {}: {e}", path.display()))
            })?;
            serde_json::from_str::<AuthConfig>(&raw).map_err(|e| {
                ApiError::Internal(format!("failed to parse {}: {e}", path.display()))
            })?
        } else {
            fallback
        };

        Ok(Self {
            auth_path,
            state: RwLock::new(initial),
        })
    }

    pub fn in_memory(initial: AuthConfig) -> Self {
        Self {
            auth_path: None,
            state: RwLock::new(initial),
        }
    }

    pub async fn snapshot(&self) -> AuthConfig {
        self.state.read().await.clone()
    }

    pub async fn status(&self) -> (bool, String) {
        let guard = self.state.read().await;
        (
            guard.admin_password_hash.is_some(),
            guard.admin_username.clone(),
        )
    }

    /// Initialize admin credentials (only allowed when no admin password hash is currently set).
    pub async fn setup(&self, username: Option<String>, password: &str) -> ApiResult<(String, u64, String)> {
        validate_password_input(password)?;
        let password_hash = hash_password_argon2id(password).await?;
        let jwt_secret = random_hex_bytes(32);

        let mut guard = self.state.write().await;
        if guard.admin_password_hash.is_some() {
            return Err(ApiError::Conflict(
                "admin account is already initialized".to_string(),
            ));
        }
        if let Some(u) = username
            && !u.trim().is_empty()
        {
            guard.admin_username = u.trim().to_string();
        }
        guard.admin_password_hash = Some(password_hash);
        guard.jwt_secret = Some(jwt_secret.clone());
        let username_out = guard.admin_username.clone();
        let ttl = guard.jwt_ttl_secs.max(60);

        self.persist_locked(&guard)?;
        let (token, exp) = sign_jwt(&jwt_secret, &username_out, ttl)?;
        Ok((token, exp, username_out))
    }

    /// Verify username + password and issue a fresh HS256 JWT.
    pub async fn login(&self, username: Option<&str>, password: &str) -> ApiResult<(String, u64, String)> {
        let (stored_user, stored_hash, secret, ttl) = {
            let guard = self.state.read().await;
            let Some(ref hash) = guard.admin_password_hash else {
                return Err(ApiError::Unauthorized(
                    "admin account not initialized; call /api/v1/auth/setup first".to_string(),
                ));
            };
            let secret = guard
                .jwt_secret
                .clone()
                .ok_or_else(|| ApiError::Internal("missing JWT secret".to_string()))?;
            (
                guard.admin_username.clone(),
                hash.clone(),
                secret,
                guard.jwt_ttl_secs.max(60),
            )
        };

        if let Some(u) = username
            && !u.trim().is_empty()
            && u.trim() != stored_user
        {
            return Err(ApiError::Unauthorized("invalid credentials".to_string()));
        }

        verify_password_argon2id(password.to_string(), stored_hash).await?;
        let (token, exp) = sign_jwt(&secret, &stored_user, ttl)?;
        Ok((token, exp, stored_user))
    }

    /// Rotate password and JWT secret so all previously issued sessions are invalidated immediately.
    pub async fn change_password(&self, old_password: &str, new_password: &str) -> ApiResult<()> {
        validate_password_input(new_password)?;

        let current_hash = {
            let guard = self.state.read().await;
            guard
                .admin_password_hash
                .clone()
                .ok_or_else(|| ApiError::Unauthorized("admin account not initialized".to_string()))?
        };

        verify_password_argon2id(old_password.to_string(), current_hash).await?;
        let new_hash = hash_password_argon2id(new_password).await?;
        let rotated_secret = random_hex_bytes(32);

        let mut guard = self.state.write().await;
        guard.admin_password_hash = Some(new_hash);
        guard.jwt_secret = Some(rotated_secret);
        self.persist_locked(&guard)?;
        Ok(())
    }

    pub async fn list_tokens(&self) -> Vec<ApiTokenView> {
        let guard = self.state.read().await;
        guard.api_tokens.iter().map(ApiTokenView::from).collect()
    }

    /// Create a scoped `hk_live_...` API token, storing only its SHA-256 hex digest.
    pub async fn create_token(
        &self,
        name: String,
        scopes: Vec<String>,
        expires_at_unix: Option<u64>,
    ) -> ApiResult<(String, ApiTokenView)> {
        let clean_name = name.trim().to_string();
        if clean_name.is_empty() {
            return Err(ApiError::BadRequest("token name cannot be empty".to_string()));
        }
        if scopes.is_empty() {
            return Err(ApiError::BadRequest(
                "at least one scope (read, write, cache) is required".to_string(),
            ));
        }

        let mut clean_scopes = Vec::new();
        for s in scopes {
            let s = s.trim().to_ascii_lowercase();
            match s.as_str() {
                "read" | "write" | "cache" => {
                    if !clean_scopes.contains(&s) {
                        clean_scopes.push(s);
                    }
                }
                _ => {
                    return Err(ApiError::BadRequest(format!(
                        "unsupported token scope '{s}' (allowed: read, write, cache)"
                    )));
                }
            }
        }

        let id = format!("tok_{}", random_hex_bytes(8));
        let plaintext = format!("{API_TOKEN_PREFIX}{}", random_hex_bytes(24));
        let token_hash = sha256_hex(plaintext.as_bytes());

        let cfg = ApiTokenConfig {
            id,
            name: clean_name,
            token_hash,
            scopes: clean_scopes,
            expires_at_unix,
        };
        let view = ApiTokenView::from(&cfg);

        let mut guard = self.state.write().await;
        guard.api_tokens.push(cfg);
        self.persist_locked(&guard)?;

        Ok((plaintext, view))
    }

    pub async fn delete_token(&self, id: &str) -> ApiResult<()> {
        let mut guard = self.state.write().await;
        let before = guard.api_tokens.len();
        guard.api_tokens.retain(|t| t.id != id);
        if guard.api_tokens.len() == before {
            return Err(ApiError::NotFound(format!("token '{id}' not found")));
        }
        self.persist_locked(&guard)?;
        Ok(())
    }

    /// Authenticate request headers (or optional query token) and enforce `RequiredAccess`.
    pub async fn authenticate(
        &self,
        headers: &HeaderMap,
        query_token: Option<&str>,
        required: RequiredAccess,
    ) -> ApiResult<Principal> {
        let credential = extract_bearer_token(headers)
            .or_else(|| extract_cookie_token(headers, SESSION_COOKIE_NAME))
            .or_else(|| query_token.map(ToString::to_string))
            .ok_or_else(|| ApiError::Unauthorized("missing authentication credentials".to_string()))?;

        let principal = self.verify_credential(&credential).await?;
        if !principal.authorizes(required) {
            return Err(ApiError::Forbidden(
                "insufficient permissions for this operation".to_string(),
            ));
        }
        Ok(principal)
    }

    pub async fn verify_credential(&self, credential: &str) -> ApiResult<Principal> {
        let guard = self.state.read().await;
        if credential.starts_with(API_TOKEN_PREFIX) {
            let digest = sha256_hex(credential.as_bytes());
            let now = now_unix_secs();
            for tok in &guard.api_tokens {
                if ct_eq_str(&tok.token_hash, &digest) {
                    if let Some(exp) = tok.expires_at_unix
                        && now >= exp
                    {
                        return Err(ApiError::Unauthorized("API token expired".to_string()));
                    }
                    return Ok(Principal::Token {
                        id: tok.id.clone(),
                        name: tok.name.clone(),
                        scopes: tok.scopes.clone(),
                    });
                }
            }
            return Err(ApiError::Unauthorized("invalid API token".to_string()));
        }

        let Some(ref secret) = guard.jwt_secret else {
            return Err(ApiError::Unauthorized("authentication not initialized".to_string()));
        };
        let claims = verify_jwt(secret, credential)?;
        Ok(Principal::Admin {
            username: claims.sub,
        })
    }

    fn persist_locked(&self, cfg: &AuthConfig) -> ApiResult<()> {
        let Some(ref path) = self.auth_path else {
            return Ok(());
        };
        let json = serde_json::to_string_pretty(cfg)
            .map_err(|e| ApiError::Internal(format!("failed to serialize auth state: {e}")))?;
        write_auth_file_atomic(path, &json)
    }
}

fn write_auth_file_atomic(path: &Path, content: &str) -> ApiResult<()> {
    write_file_atomic(path, content)
        .map_err(|e| ApiError::Internal(format!("failed to persist {}: {e}", path.display())))
}

fn validate_password_input(password: &str) -> ApiResult<()> {
    if password.is_empty() {
        return Err(ApiError::BadRequest("password cannot be empty".to_string()));
    }
    if password.len() > 256 {
        return Err(ApiError::BadRequest(
            "password exceeds maximum length of 256 bytes".to_string(),
        ));
    }
    Ok(())
}

async fn hash_password_argon2id(password: &str) -> ApiResult<String> {
    let pw = password.to_string();
    tokio::task::spawn_blocking(move || {
        let mut salt_bytes = [0u8; 16];
        rand::rng().fill(&mut salt_bytes[..]);
        let salt = SaltString::encode_b64(&salt_bytes)
            .map_err(|e| ApiError::Internal(format!("salt encode failed: {e}")))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::default());
        argon2
            .hash_password(pw.as_bytes(), &salt)
            .map(|h| h.to_string())
            .map_err(|e| ApiError::Internal(format!("argon2id hash failed: {e}")))
    })
    .await
    .map_err(|e| ApiError::Internal(format!("argon2 task failed: {e}")))?
}

async fn verify_password_argon2id(password: String, encoded_hash: String) -> ApiResult<()> {
    tokio::task::spawn_blocking(move || {
        let parsed = PasswordHash::new(&encoded_hash)
            .map_err(|e| ApiError::Internal(format!("corrupt password hash: {e}")))?;
        Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .map_err(|_| ApiError::Unauthorized("invalid credentials".to_string()))
    })
    .await
    .map_err(|e| ApiError::Internal(format!("argon2 verify task failed: {e}")))?
}

fn random_hex_bytes(len: usize) -> String {
    let mut buf = vec![0u8; len];
    rand::rng().fill(&mut buf[..]);
    hex::encode(buf)
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn sign_jwt(secret: &str, subject: &str, ttl_secs: u64) -> ApiResult<(String, u64)> {
    let now = now_unix_secs();
    let exp = now.saturating_add(ttl_secs);

    let header = JwtHeader {
        alg: "HS256".to_string(),
        typ: "JWT".to_string(),
    };
    let claims = JwtClaims {
        sub: subject.to_string(),
        iat: now,
        exp,
        jti: random_hex_bytes(8),
    };

    let h_json = serde_json::to_vec(&header)
        .map_err(|e| ApiError::Internal(format!("jwt header serialize failed: {e}")))?;
    let c_json = serde_json::to_vec(&claims)
        .map_err(|e| ApiError::Internal(format!("jwt claims serialize failed: {e}")))?;

    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(&h_json),
        URL_SAFE_NO_PAD.encode(&c_json)
    );
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|e| ApiError::Internal(format!("hmac key init failed: {e}")))?;
    mac.update(signing_input.as_bytes());
    let sig = mac.finalize().into_bytes();
    let token = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig));
    Ok((token, exp))
}

fn verify_jwt(secret: &str, token: &str) -> ApiResult<JwtClaims> {
    let mut parts = token.split('.');
    let Some(h_b64) = parts.next() else {
        return Err(ApiError::Unauthorized("malformed JWT".to_string()));
    };
    let Some(c_b64) = parts.next() else {
        return Err(ApiError::Unauthorized("malformed JWT".to_string()));
    };
    let Some(s_b64) = parts.next() else {
        return Err(ApiError::Unauthorized("malformed JWT".to_string()));
    };
    if parts.next().is_some() {
        return Err(ApiError::Unauthorized("malformed JWT".to_string()));
    }

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(s_b64)
        .map_err(|_| ApiError::Unauthorized("invalid JWT signature encoding".to_string()))?;
    let signing_input = format!("{h_b64}.{c_b64}");

    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|e| ApiError::Internal(format!("hmac verify init failed: {e}")))?;
    mac.update(signing_input.as_bytes());
    mac.verify_slice(&sig_bytes)
        .map_err(|_| ApiError::Unauthorized("invalid or rotated JWT signature".to_string()))?;

    let h_bytes = URL_SAFE_NO_PAD
        .decode(h_b64)
        .map_err(|_| ApiError::Unauthorized("invalid JWT header".to_string()))?;
    let header: JwtHeader = serde_json::from_slice(&h_bytes)
        .map_err(|_| ApiError::Unauthorized("invalid JWT header JSON".to_string()))?;
    if header.alg != "HS256" {
        return Err(ApiError::Unauthorized("unsupported JWT algorithm".to_string()));
    }

    let c_bytes = URL_SAFE_NO_PAD
        .decode(c_b64)
        .map_err(|_| ApiError::Unauthorized("invalid JWT claims".to_string()))?;
    let claims: JwtClaims = serde_json::from_slice(&c_bytes)
        .map_err(|_| ApiError::Unauthorized("invalid JWT claims JSON".to_string()))?;

    if now_unix_secs() >= claims.exp {
        return Err(ApiError::Unauthorized("JWT expired".to_string()));
    }
    Ok(claims)
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<String> {
    let val = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let trimmed = val.trim();
    if trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
        let tok = trimmed[7..].trim();
        if !tok.is_empty() {
            return Some(tok.to_string());
        }
    }
    None
}

fn extract_cookie_token(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(header::COOKIE) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let trimmed = pair.trim();
            if let Some((k, v)) = trimmed.split_once('=')
                && k.trim() == name
            {
                let v = v.trim();
                if !v.is_empty() {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

pub(crate) fn build_session_cookie(token: &str, max_age_secs: u64) -> String {
    format!("{SESSION_COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age_secs}")
}

pub(crate) fn clear_session_cookie() -> String {
    format!("{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0")
}

/// Remove sensitive credential secrets before returning `HarukaConfig` via `GET /api/v1/config`.
pub fn redact_config(cfg: &haruka_pipeline::HarukaConfig) -> haruka_pipeline::HarukaConfig {
    let mut sanitized = cfg.clone();
    sanitized.auth.admin_password_hash = None;
    sanitized.auth.jwt_secret = None;
    sanitized.auth.api_tokens.clear();
    sanitized
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn setup_login_password_rotation_and_scoped_tokens() {
        let mgr = AuthManager::in_memory(AuthConfig::default());
        assert!(!mgr.status().await.0);

        let (jwt1, _, _) = mgr.setup(Some("haruka".into()), "secret-123").await.unwrap();
        assert!(mgr.setup(None, "other").await.is_err());

        assert!(matches!(
            mgr.verify_credential(&jwt1).await.unwrap(),
            Principal::Admin { .. }
        ));

        let (tok_plain, tok_view) = mgr
            .create_token("ci-reader".into(), vec!["read".into()], None)
            .await
            .unwrap();
        assert!(tok_plain.starts_with(API_TOKEN_PREFIX));
        let principal = mgr.verify_credential(&tok_plain).await.unwrap();
        assert!(principal.authorizes(RequiredAccess::Read));
        assert!(!principal.authorizes(RequiredAccess::Write));
        assert!(!principal.authorizes(RequiredAccess::CacheMutate));

        // Password change rotates JWT secret so old JWT is rejected immediately.
        mgr.change_password("secret-123", "new-secret-456")
            .await
            .unwrap();
        assert!(mgr.verify_credential(&jwt1).await.is_err());

        let (jwt2, _, _) = mgr.login(Some("haruka"), "new-secret-456").await.unwrap();
        assert!(mgr.verify_credential(&jwt2).await.is_ok());

        mgr.delete_token(&tok_view.id).await.unwrap();
        assert!(mgr.verify_credential(&tok_plain).await.is_err());
    }
}
