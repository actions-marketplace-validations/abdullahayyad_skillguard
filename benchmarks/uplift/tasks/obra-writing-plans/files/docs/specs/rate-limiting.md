# Rate limiting

Protect the API from abuse.

- Limit each client IP to 60 requests per rolling 60 seconds on `/api/search`.
- Limit `/api/login` to 5 failed attempts per IP per 15 minutes. Successful logins do not count.
- When a limit is hit, respond `429` with JSON `{"error": "rate_limited", "retry_after": <seconds>}` and a `Retry-After` header.
- Limits must be configurable through app config keys `SEARCH_LIMIT_PER_MINUTE` and `LOGIN_MAX_FAILURES`.
- No new runtime dependencies; in-memory storage is fine (single process).
- Behind our proxy the client IP is the first address in `X-Forwarded-For`.
