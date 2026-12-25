use std::sync::{Arc, Mutex};

use metal_auth::{ConfigError, SessionConfig};
use tracing_subscriber::layer::SubscriberExt;

#[derive(Clone, Default)]
struct MemoryLogCapture {
    logs: Arc<Mutex<Vec<String>>>,
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for MemoryLogCapture {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut visitor = StringVisitor(String::new());
        event.record(&mut visitor);
        if let Ok(mut logs) = self.logs.lock() {
            logs.push(visitor.0);
        }
    }
}

struct StringVisitor(String);

impl tracing::field::Visit for StringVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(&format!("{}: {:?}; ", field.name(), value));
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.0.push_str(&format!("{}: {}; ", field.name(), value));
    }
}

#[test]
fn unprefixed_session_cookie_name_warns_prefixed_stays_silent() {
    assert_eq!(SessionConfig::default_cookie_name(), "sid");

    let capture = MemoryLogCapture::default();
    let subscriber = tracing_subscriber::registry().with(capture.clone());
    let _guard = tracing::subscriber::set_default(subscriber);
    tracing::callsite::rebuild_interest_cache();

    for (name, expect_warning) in [
        ("sid", true),
        ("my_session", true),
        ("__host", true),
        ("__Host-sid", false),
        ("__Secure-sid", false),
    ] {
        capture.logs.lock().unwrap().clear();

        let cfg = SessionConfig {
            cookie_name: name.to_string(),
            ..SessionConfig::default()
        };
        cfg.validate()
            .unwrap_or_else(|e| panic!("validate({name}) must be Ok: {e:?}"));

        let logs = capture.logs.lock().unwrap().join("\n");
        if expect_warning {
            assert!(
                logs.contains("unprefixed_session_cookie_name"),
                "warning must fire for {name}: {logs}"
            );
            assert!(
                logs.contains("__Host-"),
                "warning must name the preferred form for {name}: {logs}"
            );
        } else {
            assert!(
                !logs.contains("unprefixed_session_cookie_name"),
                "warning must stay silent for {name}: {logs}"
            );
        }
    }

    for name in ["__host-sid", "__secure-sid", "__HoSt-sid"] {
        capture.logs.lock().unwrap().clear();

        let cfg = SessionConfig {
            cookie_name: name.to_string(),
            ..SessionConfig::default()
        };
        assert!(
            matches!(
                cfg.validate(),
                Err(ConfigError::InvalidValue {
                    field: "cookie_name",
                    ..
                })
            ),
            "{name} must be rejected for non-canonical prefix casing"
        );

        let logs = capture.logs.lock().unwrap().join("\n");
        assert!(
            !logs.contains("unprefixed_session_cookie_name"),
            "warning must not fire for rejected name {name}: {logs}"
        );
    }
}
