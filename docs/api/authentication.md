# Authentication

The API uses API key authentication for all protected endpoints.

## API Key Header

Include the API key in the `X-API-Key` header:

```bash
curl -H "X-API-Key: your-api-key" http://localhost:80/api/v1/asn/15169
```

## Configuration

The API key is configured via the `API_SECRET_KEY` environment variable. This variable is **required** -- the API will not start without it.

### Generate a Secure Key

```bash
openssl rand -hex 32
```

### Set in Environment

Add to your `.env` file:

```bash
API_SECRET_KEY=your-generated-key-here
```

After changing a key, recreate the container so that it reads the new value
(`docker compose restart` keeps the old environment):

```bash
docker compose up -d asn-api
```

## Admin Key

`POST /v1/whitelist` takes an ASN out of the firewall feed, so it requires a second key, `API_ADMIN_KEY` (at least 32 characters, different from `API_SECRET_KEY`), sent in the same `X-API-Key` header. When it is not configured, the route answers `403`.

## Error Responses

Authentication failures return a structured error envelope:

```json
{
  "error": "Invalid or Missing API Key",
  "code": "HTTP_403",
  "request_id": "1711700400-a1b2c3d4"
}
```

Failed authentication attempts are logged with the client IP address for security monitoring.

## Public Endpoints

The following endpoints do not require authentication:

| Endpoint | Description |
|----------|-------------|
| `GET /api/` | Service information |
| `GET /api/health` | Health check with dependency status |
| `GET /api/docs` | Swagger UI |
| `GET /api/redoc` | ReDoc documentation |
| `GET /api/openapi.json` | OpenAPI specification |

## Rate Limiting

All requests (authenticated or not) are subject to per-IP rate limiting. Limits are enforced atomically via Redis and returned in response headers:

| Header | Description |
|--------|-------------|
| `X-RateLimit-Limit` | Requests allowed per minute |
| `X-RateLimit-Remaining` | Remaining requests in window |
| `X-RateLimit-Reset` | Window reset (Unix timestamp) |
| `Retry-After` | Seconds until limit resets (429 responses only) |

Configure the limit via the `API_RATE_LIMIT` environment variable (default: 100 requests/minute).

## Named Read Keys

Give each consumer (a firewall pulling the EDL, a dashboard, a script) its own
key, so that one can be revoked without touching the others. `API_READ_KEYS` is
a comma separated list of `name:key` pairs:

```bash
API_READ_KEYS=edl-firewall:KEY_ONE,soc-dashboard:KEY_TWO
```

Names use letters, digits, `.`, `_` and `-`; `default` is reserved for
`API_SECRET_KEY`. Keys have at least 32 characters and must all differ,
including from the two other keys. The API refuses to start otherwise.

Named keys can do what `API_SECRET_KEY` can, and cannot change the whitelist.

**Revoke a key:** remove its entry and run `docker compose up -d asn-api`. The
API is recreated, which also closes open `/v1/stream` connections.

**Retire `API_SECRET_KEY`:** it cannot be empty. Move its consumers to named
keys, then set it to a new value that nobody holds.

Each authenticated request is logged as `api_auth` (`ws_auth` for the stream)
with `key_name`, so you can see who still uses a key before removing it. Keys
are not scoped and do not expire.
