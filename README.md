# qubi backend

Express API for the qubi research alpha. The live route exercises the packaged SDK on synthetic files. The public evidence route checks two pinned V14 receipts against their archived public records. [Frontend](https://github.com/qubi-protocol/frontend) · [Protocol and SDK](https://github.com/qubi-protocol/protocol)

## Run locally

Use Node.js 26.x.

```sh
npm ci
npm test
npm start
```

Open [the API documentation](http://127.0.0.1:3001/docs.html). The local server binds to loopback on port 3001. Set `PORT` to override it.

```sh
curl http://127.0.0.1:3001/api/status

curl http://127.0.0.1:3001/api/demo \
  -H 'Content-Type: application/json' \
  -d '{"scenario":"seal-audit-recover"}'

curl http://127.0.0.1:3001/api/verify \
  -H 'Content-Type: application/json' \
  -d '{"delivery":"alternate","receipt":"generic"}'
```

The live example generates ephemeral ML-DSA-65 and ML-KEM-768 keys, seals two files, audits three recovery slots, verifies all three opens, and rejects a changed authentication tag. The rejection uses the altered batch’s actual digest to exercise the inner authenticated-decryption check. The SDK audit uses private witnesses kept inside the demo process. [API contract](docs/api.md)

The public evidence route verifies signatures, recomputes public-key preprocessing, validates each selected receipt hash, and compares literal journal bytes. Its response reports the separately recorded native STARK verification outcome. [Evidence and trust model](docs/evidence.md)

```mermaid
flowchart LR
    F["Frontend"] --> E["Express API"]
    E --> D["Live SDK demo"]
    D --> B["Seal, audit, recover, reject tampering"]
    E --> V["Public evidence check"]
    V --> R["Signed V14 records and pinned receipts"]
    N["Archived native STARK replay"] --> R
```

## SDK dependency

The backend installs `@qubi-protocol/sdk@0.1.2` from the public npm registry. The lockfile pins the registry tarball and its SHA-512 integrity. Both `GET /api/status` and the live demo's evidence report the version exported by the installed SDK. [Package on npm](https://www.npmjs.com/package/@qubi-protocol/sdk/v/0.1.2) · [Protocol source](https://github.com/qubi-protocol/protocol)

## Deploy with Vercel CLI

The project uses Vercel’s Express framework preset and Node 26.x runtime. The Express app is exported from `app.js`. There are no application secrets or runtime environment variables to set. Use CLI 65.8.0 or newer for Node 26 prebuilt deployments. [Express on Vercel](https://vercel.com/docs/frameworks/backend/express) · [Vercel Node 26 runtime](https://vercel.com/changelog/node-js-26-lts-is-now-generally-available-on-vercel)

From this repository, use `vercel link` to select the intended `qubi-backend` project, then confirm its owner and project before deploying.

```sh
vercel link
vercel project inspect --non-interactive
vercel deploy
```

Smoke-test the preview’s `GET /api/status` and both POST routes before promoting it with `vercel deploy --prod`. A deployment enabled for preview protection can be tested with `vercel curl`. [Vercel CLI deployments](https://vercel.com/docs/cli/deploy)
