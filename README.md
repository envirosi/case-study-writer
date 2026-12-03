# Case Study Writer — Enviro Trees UK

Drafts the wording for Enviro Trees two-page case studies (overview, challenges, solutions, results, outcome) from case details and the spec of works, using Claude.

## Running on Railway
Variables on the service:

| Variable | Purpose |
|---|---|
| `DATABASE_URL` | `${{Postgres.DATABASE_URL}}` |
| `ANTHROPIC_API_KEY` | From console.anthropic.com. Writing is switched off until it's set. |
| `ADMIN_EMAILS` | Comma-separated. These accounts are approved and made admin on sign-up. Default `simon@envirotrees.uk`. |
| `ALLOWED_DOMAINS` | Optional. Only these email domains can sign up, e.g. `envirotrees.uk`. Blank = any domain (still needs approval). |
| `CLAUDE_MODEL` | Optional. Default `claude-sonnet-5-5`. |
| `DAILY_LIMIT_PER_USER` | Optional. Drafts per person per 24 hours. Default 80. |

## Accounts
Anyone can sign up; new accounts wait in **Team** until an admin approves them. Admins can approve, decline, remove access and make other admins. Usage per person is shown there too.

## Local
`DATABASE_URL=postgres://... NODE_ENV=development npm start`
