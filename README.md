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
