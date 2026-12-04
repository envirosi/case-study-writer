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
| `OPENAI_API_KEY` | Optional. Switches on AI banner images (Images tab). Shot lists and diagrams use Claude and work without it. |
| `OPENAI_IMAGE_MODEL` | Optional. Default `gpt-image-2.5-flare`, falls back to `gpt-image-2`. |
| `OPENAI_IMAGE_QUALITY` | Optional. `low`, `medium` (default) or `high`. |
| `IMAGE_DAILY_LIMIT_PER_USER` | Optional. Banner images per person per 24 hours. Default 20. |

## Images tab
- **Photo shot list**: which real site photo suits each template slot, with captions.
- **Diagrams of the works**: Claude draws on-brand SVG diagrams from the case study facts (download PNG/SVG or place in the sheet preview). SVGs are sanitised server-side.
- **Banner image**: AI photo-style illustration via OpenAI, labelled as illustrative. For the banner only, never as before/after evidence.

## Accounts
Anyone can sign up; new accounts wait in **Team** until an admin approves them. Admins can approve, decline, remove access and make other admins. Usage per person is shown there too.

## Local
`DATABASE_URL=postgres://... NODE_ENV=development npm start`
