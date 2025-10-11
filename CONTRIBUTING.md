# Contributing

Use Node.js 24, npm, Docker, and Docker Compose v2. Install workspace dependencies with
`npm ci`, generate Prisma clients with `npm run generate`, and run `npm run check`,
`npm run build`, and `npm test`. Start the stack for Playwright and network smoke tests.

Contribute focused commits with a description of the observed problem or feature. Keep lockfile
updates with their dependency changes and include an explicit Prisma migration for schema changes.
Keep credentials, production logs, database dumps, Terraform state, and unrelated artifacts out of Git.
Use inert test fixtures and the local Compose stack for traffic verification.
