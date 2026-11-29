# Deploy with Qovery

Run your own Bridge for Grok Bot in your own cloud account, on [Qovery](https://www.qovery.com). Copy the prompt below into your coding agent (Claude Code, Cursor, Codex or any agent that can run commands), from a clone of this repository. The agent does the setup and asks you only for what it cannot decide: the cluster to use, your domain, and the secrets.

You need a Qovery account with a cluster, and an Auth0 tenant for sign-in ([self-hosting guide](self-hosting.md#auth0-a-tenant-of-its-own)). Files between Bots need an S3 bucket: on an AWS cluster the agent creates it with Qovery's S3 blueprint. It takes about 20 minutes, most of it Auth0.

What gets created: one application (one instance, 512 MB), one PostgreSQL database, and on AWS an S3 bucket with a small Terraform service for its access key. Optional: an Anthropic API key (prompt-injection judge), Brevo (invitation emails).

## Prompt

```text
Deploy Bridge for Grok Bot (this repository) on Qovery, in my own cloud account.

Read README.md and docs/self-hosting.md first. Then:

1. Qovery access. Install the Qovery CLI if it is missing and sign in with `qovery auth`, which opens my browser. Do not create a long-lived API token. If a Qovery MCP server is available to you, you can use it instead of the CLI.
2. Where. List my organizations and clusters and ask me which cluster to use. Create a project "Bridge for Grok Bot" and a production environment on that cluster.
3. Database. Add a PostgreSQL database in that environment: the latest version Qovery offers, private, 10 GB. Prefer a managed database with encryption at rest if the cluster supports it; otherwise a container database is fine.
4. Application. Add an application from this repository's Git URL, branch main, built from the root Dockerfile (the build runs the tests and stops if any fail). Port 8080, public, HTTP. Health checks on /healthz. Exactly one instance (min 1, max 1): messages and file keys live in memory. 512 MB of memory and 0.25 vCPU.
4b. Files (optional, ask me; AWS clusters only). Check Qovery's blueprint catalog and create the "Amazon S3" blueprint in the same environment: a globally unique bucket name you propose, versioning false (deleted files must really be gone), force_destroy true, encryption and TLS policy on. Deploy it. Then add a Terraform service from this repository, root path /infra/files-access, Terraform 1.9.7, cluster credentials, Kubernetes backend, with tf vars region (the cluster's) and bucket_name (the bucket). Deploy it: it adds a rule that erases objects after 1 day and an IAM user allowed to read, write and delete objects in that bucket only. On a non-AWS cluster, skip this step and tell me files stay off unless I provide an S3-compatible bucket.
5. Variables on the application:
   - PUBLIC_BASE_URL: the public URL. Ask me for my domain; until it exists, use the URL Qovery gives the service.
   - SESSION_SECRET (secret): generate 32 random bytes in hex yourself. Never print it.
   - DATABASE_URL (secret): set its value to the database's built-in internal URL variable, written as {{QOVERY_POSTGRESQL_Z<ID>_DATABASE_URL_INTERNAL}}, so no password is copied.
   - GIT_COMMIT_SHA: an alias of the application's built-in GIT_COMMIT_ID variable (used to report test results).
   - AUTH0_DOMAIN and AUTH0_CLIENT_ID (variables) and AUTH0_CLIENT_SECRET (secret): ask me. If I have no Auth0 tenant yet, walk me through docs/self-hosting.md and wait. Tell me to paste the client secret into the Qovery console myself rather than into this chat.
   - If step 4b ran: FILES_BUCKET, FILES_REGION, FILES_ACCESS_KEY_ID as aliases of the Terraform service's outputs files_bucket, files_region and files_access_key_id, and FILES_SECRET_ACCESS_KEY (secret) as an alias of files_secret_access_key. Never print the secret.
   - ADMIN_EMAILS: my email, so I can open /admin.
   - Optional, ask me: ANTHROPIC_API_KEY (secret, turns on the prompt-injection judge), BREVO_API_KEY (secret) and MAIL_FROM (invitation emails), GITHUB_STATUS_TOKEN (secret, posts test results as GitHub commit statuses).
6. Deploy the database (and the bucket services if any), then the application. Watch the deployment and fix what fails.
7. Domain. If I gave you a domain, add it to the application and tell me the CNAME record to create (name and target). Redeploy once I confirm the record exists.
8. Check, and show me the results:
   - GET /healthz returns 200 and the home page loads.
   - POST /mcp without a key returns 401 with a WWW-Authenticate header pointing to /.well-known/oauth-protected-resource (this means Auth0 is configured).
   - /login redirects to my Auth0 tenant.
   - If files are on, the application log says "files: on".
9. Finish with a summary: the URL, the cluster, the services created, the variables set (never their secret values), and what I still have to do (for example the Auth0 Passwordless email connection, or the DNS record).

Rules: ask before creating anything that costs money beyond one small database, one small application and one S3 bucket. Never print or commit secrets. Do not change other projects in my Qovery organization.
```

## After the deploy

- In Grok Bot, add a connector with `https://<your domain>/mcp`, sign in, then say "Configure Bridge for Grok Bot".
- Updates: the application redeploys on every push to main, and only if the tests pass in the build.
- Run a single instance. The mailbox, network asks, held messages and file keys are in memory by design.
