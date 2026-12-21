#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
use std::sync::Arc;

#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
use axum::Router;

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
use crate::{
    config::Config,
    email::{dispatcher::EmailDispatcher, hook::SharedEmailSender},
    error::AppError,
    state::{self, AppState},
};

pub mod models;
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub mod service;

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
pub use crate::handler::auth::routes as auth_routes;
pub use models::*;
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub use service::{AuthService, AuthServiceImpl, AuthenticatedLogin};

/// Framework-neutral authentication core holding validated [`AppState`].
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
#[derive(Clone)]
pub struct AuthCore {
    state: AppState,
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
impl AuthCore {
    /// Initializes an `AuthCore` instance with the given configuration and a default `EmailDispatcher`.
    pub async fn new(cfg: Config) -> Result<Self, AppError> {
        let dispatcher = state::create_email_dispatcher(&cfg, None);
        Self::with_dispatcher(cfg, dispatcher).await
    }

    /// Initializes an `AuthCore` instance from the process environment.
    pub async fn from_env() -> Result<Self, AppError> {
        Self::new(Config::from_env()?).await
    }

    /// Initializes an `AuthCore` instance with the given configuration and a configured [`SharedEmailSender`].
    pub async fn with_email_sender(
        cfg: Config,
        sender: SharedEmailSender,
    ) -> Result<Self, AppError> {
        let dispatcher = state::create_email_dispatcher(&cfg, Some(sender));
        Self::with_dispatcher(cfg, dispatcher).await
    }

    /// Constructs an `AuthCore` instance with an explicit [`EmailDispatcher`].
    pub async fn with_dispatcher(
        cfg: Config,
        dispatcher: Arc<EmailDispatcher>,
    ) -> Result<Self, AppError> {
        let state = AppState::with_dispatcher_for_backend(cfg, dispatcher).await?;
        Self::from_state(state)
    }

    /// Constructs an `AuthCore` instance from an existing [`AppState`].
    pub fn from_state(state: AppState) -> Result<Self, AppError> {
        state.config.validate()?;
        Ok(Self { state })
    }

    /// Returns a reference to the inner [`AppState`].
    pub fn state(&self) -> &AppState {
        &self.state
    }

    /// Consumes the `AuthCore` instance and returns the inner [`AppState`].
    pub fn into_state(self) -> AppState {
        self.state
    }
}

/// Main authentication facade providing the configured HTTP [`Router`].
#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
#[derive(Clone)]
pub struct Auth {
    pub router: Router,
}

#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
impl Auth {
    /// Initializes an `Auth` instance with the given configuration and a default `EmailDispatcher`.
    ///
    /// Reads no environment and no file: everything, including the auth settings, comes
    /// from `cfg`.
    pub async fn new(cfg: Config) -> Result<Self, AppError> {
        let core = AuthCore::new(cfg).await?;
        Self::from_state(core.into_state())
    }

    /// Initializes an `Auth` instance from the process environment.
    ///
    /// The only constructor that reads the environment. A deployment that configures the
    /// library from env calls this instead of [`Auth::new`].
    pub async fn from_env() -> Result<Self, AppError> {
        let core = AuthCore::from_env().await?;
        Self::from_state(core.into_state())
    }

    /// Initializes an `Auth` instance with the given configuration and a configured [`SharedEmailSender`].
    pub async fn with_email_sender(
        cfg: Config,
        sender: SharedEmailSender,
    ) -> Result<Self, AppError> {
        let core = AuthCore::with_email_sender(cfg, sender).await?;
        Self::from_state(core.into_state())
    }

    /// Constructs an `Auth` instance with an explicit [`EmailDispatcher`].
    pub async fn with_dispatcher(
        cfg: Config,
        dispatcher: Arc<EmailDispatcher>,
    ) -> Result<Self, AppError> {
        let core = AuthCore::with_dispatcher(cfg, dispatcher).await?;
        Self::from_state(core.into_state())
    }

    /// Constructs an `Auth` instance from an existing [`AppState`].
    pub fn from_state(state: AppState) -> Result<Self, AppError> {
        state.config.validate()?;
        let router = crate::adapter::axum::router::create_router(state)?;
        Ok(Self { router })
    }

    /// Consumes the `Auth` instance and returns the inner [`Router`].
    pub fn into_router(self) -> Router {
        self.router
    }

    /// Returns a clone of the inner [`Router`].
    pub fn router(&self) -> Router {
        self.router.clone()
    }
}

#[cfg(all(test, feature = "postgres", feature = "axum"))]
mod tests {
    use super::*;

    #[test]
    fn test_auth_router_accessors() {
        let router = Router::new();
        let auth = Auth { router };
        let _cloned: Router = auth.router();
        let _consumed: Router = auth.into_router();
    }
}
