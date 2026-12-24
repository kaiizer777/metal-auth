<div align="center">

# 🛡️ Metal-Auth

**A composable, high-performance authentication library for Rust.**

<p>
  <a href="https://crates.io/crates/metal-auth"><img src="https://img.shields.io/crates/v/metal-auth?style=flat-square&color=dea584&logo=rust" alt="Crates.io"></a>
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/rust-1.94%2B-orange?style=flat-square&logo=rust" alt="Rust 1.94+"></a>
<a href="LICENSE">
    <img src="https://img.shields.io/badge/license-MIT-22c55e?style=flat-square" alt="License: MIT" />
  </a>
</p>

<sub>
  <a href="#features">Features</a> •
  <a href="#installation">Installation</a> •
  <a href="#quick-start">Quick Start</a> •
  <a href="#architecture">Architecture</a> •
  <a href="#contributing">Contributing</a>
</sub>

</div>

---

## Features

| Capability | Description |
| :--- | :--- |
| **🌐 OAuth 2.0 Providers** |**Google**, **GitHub**, **Apple**, Microsoft, Discord, Facebook, and X. |
| **🗄️ Database Backends** | PostgreSQL, MySQL, and MongoDB behind one store trait. |
| **🔐 Argon2id Crypto** | Memory-hard password hashing and constant-time verification out of the box. |
| **🎟️ Session Lifecycle** | Secure session token generation, validation, rotation, and revocation. |
| **🚦 Rate Limiting** | Sliding-window rate limiting backed by the shared database store, enforced on bare and hardened routers. |

**Facebook:** login is authenticated by the Facebook identity; the email Facebook returns is
not treated as verified. A first Facebook login creates a local account whose email starts
unverified. That link is trusted only for the Facebook identity, not the email: when the
mailbox owner proves ownership through email verification or password reset, any Facebook
identity linked while the account was unverified is unlinked and the account's sessions are
revoked in the same transaction. Facebook linked after the account is verified is kept. A
Facebook email that matches an existing account does not attach automatically — link Facebook
from the signed-in account instead. Facebook users who do not grant the email permission
cannot sign in.

**Session cookie:** the default session cookie name is `sid` and is unchanged. It carries no
`__Host-`/`__Secure-` prefix, so the browser prefix protections (notably against subdomain
cookie tossing) do not apply; startup logs a warning for any unprefixed name. Prefix
recognition is case-insensitive (RFC 6265bis), so any name matching `__Host-`/`__Secure-`
in non-canonical casing is rejected at startup. Prefer a canonical `__Host-` name where the
deployment satisfies its rules (Secure attribute, `Path=/`, no Domain attribute). Renaming
the cookie signs existing sessions out.

---

## Installation

```bash
# Default: PostgreSQL + Axum adapter (`default = ["postgres", "axum"]`)
cargo add metal-auth

# Framework-neutral core (no Axum), e.g. with PostgreSQL
cargo add metal-auth --no-default-features --features postgres
```

---

## Contributing

Contributions are welcome! Please review [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines, code style, and pull request instructions, and adhere to our [Code of Conduct](CODE_OF_CONDUCT.md). For security disclosures, see [SECURITY.md](SECURITY.md).

## License

This project is licensed under the [MIT License](LICENSE).
