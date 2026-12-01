<div align="center">

# 🛡️ Metal-Auth

**A composable, high-performance authentication library for Rust.**

<p>
  <a href="https://crates.io/crates/metal-auth"><img src="https://img.shields.io/crates/v/metal-auth?style=for-the-badge&color=dea584&logo=rust" alt="Crates.io"></a>
  <a href="https://github.com/kaiizer777/metal-auth/actions"><img src="https://img.shields.io/github/actions/workflow/status/kaiizer777/metal-auth/ci.yml?branch=main&style=for-the-badge&logo=githubactions&logoColor=white" alt="CI Status"></a>
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/rust-1.75%2B-orange?style=for-the-badge&logo=rust" alt="Rust 1.75+"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue?style=for-the-badge" alt="MIT License"></a>
</p>

<p>
  <a href="#features">Features</a> •
  <a href="#installation">Installation</a> •
  <a href="#quick-start">Quick Start</a> •
  <a href="#architecture">Architecture</a> •
  <a href="#contributing">Contributing</a>
</p>

</div>

---

## Features

| Capability | Description |
| :--- | :--- |
| **🔐 Argon2id Crypto** | Memory-hard password hashing and constant-time verification out of the box. |
| **🌐 OAuth 2.0 Providers** | First-class integrations for **Google**, **GitHub**, and **Apple** with clean core abstractions. |
| **🎟️ Session Lifecycle** | Secure session token generation, validation, rotation, and revocation. |
| **🚦 Rate Limiting** | Built-in sliding-window and token-bucket rate limiters to protect auth endpoints. |
| **🗄️ SQL Adapters** | Pluggable storage interfaces with production-ready relational SQL implementations. |
| **🧩 Plugin Architecture** | Extensible plugin system, including built-in email/password credential authentication. |

---

## Installation

Coming soon (not yet published to crates.io).

---

## Architecture

### Why This Structure?

| Principle | Description |
| :--- | :--- |
| **Zero Logic in `lib.rs`** | Keeps the crate root as a clean API entry point and avoids monolithic file bloat. |
| **Modern Module Layout** | Follows the Rust 2018+ idiom (`name.rs` + `name/` folder) with zero `mod.rs` files. |
| **Single-Purpose Isolation** | Auth mechanisms, crypto routines, and DB adapters stay decoupled and independently testable. |

<details>
<summary><strong>📂 View Full Project Tree</strong></summary>

```text
metal-auth/
├── src/
│   ├── lib.rs                      # Public facade (re-exports, MetalAuth builder, Config)
│   ├── session.rs                  # Session token generation, validation, and lifecycle
│   ├── crypto.rs                   # Password hashing (Argon2id) and constant-time comparison
│   ├── schema.rs                   # Domain models (User, Session, Account)
│   ├── oauth.rs                    # OAuth core abstractions
│   ├── oauth/
│   │   └── providers.rs            # Provider integrations (Google, GitHub, Apple)
│   ├── ratelimit.rs                # Sliding-window and token-bucket rate limiting
│   ├── adapters.rs                 # Storage interface definitions
│   ├── adapters/
│   │   └── sql.rs                  # Relational SQL adapter implementations
│   ├── plugins.rs                  # Plugin interface definition
│   └── plugins/
│       └── credential_password.rs  # Email/password authentication plugin
├── examples/
│   └── basic_axum.rs               # Example integration with Axum
└── docs/                           # Documentation and architecture guides
```

</details>

---

## Contributing

Contributions are welcome! Please review [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines, code style, and pull request instructions, and adhere to our [Code of Conduct](CODE_OF_CONDUCT.md). For security disclosures, see [SECURITY.md](SECURITY.md).

## License

This project is licensed under the [MIT License](LICENSE).
