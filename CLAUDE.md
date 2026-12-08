# Case Study Writer — notes for Claude

Enviro Trees UK staff tool that drafts two-page client case studies (title, strapline, service, overview, challenges, solutions, results, outcome) and helps with images and PDF export. Owner: Simon (simon@envirotrees.uk, admin).

## Stack and deploy
- Node 20+, Express, Postgres (`pg`), `bcryptjs`, `@anthropic-ai/sdk`. No build step.
- `server.js` — API, auth, Claude/OpenAI calls, migrations (run on startup, `CREATE ... IF NOT EXISTS` / `ADD COLUMN IF NOT EXISTS`).
- `public/index.html` — whole front end (vanilla JS, one file). `public/shared.js` — hub terms, limits, example case, used by browser and server. `public/vendor/` — html2canvas and jsPDF for the PDF button.
- Hosted on Railway: project **case-study-writer**, service **case-study-writer** + **Postgres**, region US East. Pushing to `main` on GitHub `envirosi/case-study-writer` auto-deploys. Live at https://case-study-writer-production.up.railway.app
- Push with the work GitHub account (envirosi), not the personal one.

## Variables (Railway service)
`DATABASE_URL`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY` (banner images, optional), `ADMIN_EMAILS` (simon@envirotrees.uk), `ALLOWED_DOMAINS` (envirotrees.uk), optional `CLAUDE_MODEL`, `DAILY_LIMIT_PER_USER`, `IMAGE_DAILY_LIMIT_PER_USER`, `OPENAI_IMAGE_MODEL`, `OPENAI_IMAGE_QUALITY`.

## Behaviour to keep
- Self sign-up into an approval queue; admins approve in the Team dialog.
- Library entries are private to their author unless shared; admins see all. Style examples come only from the user's own or shared entries.
- Images (photos, diagrams, banner) are stored per case study in `csw_images` (bytea), shrunk client-side to 2000px JPEG; SVGs are sanitised server-side and served with a sandbox CSP.
- Claude calls use `tool_choice: auto` with an instruction to call the tool, plus a text-JSON fallback. The current model rejects forced tool choice.
- Never invent quantities, dates or client feedback; unknowns go to the "checks" list.
- AI banner images are labelled illustrative and are for the banner only, never before/after photos.

## Testing locally
`DATABASE_URL=postgres://... NODE_ENV=development npm start`. `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL` can point at a mock server.
