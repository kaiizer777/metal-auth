Startup now rejects an `OAUTH_STATE_COOKIE_NAME` that collides with the session, CSRF or TOTP challenge cookie name, so a configuration that previously booted with a colliding name fails to start.

Session cookies are now resolved across all `Cookie` header fields and fail closed when values conflict: OAuth callbacks report a session error and keep the OAuth state cookie for a retry, logout returns 401 instead of a silent 204, and the public session cookie reader no longer returns a value for conflicting duplicates.
