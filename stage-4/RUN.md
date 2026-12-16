# Run Exposure Stage 4

From the repository root, build and start the service with Docker:

```sh
docker build -t exposure-stage4 ./stage-4
docker run -d --name exposure-stage4 -e PORT=8080 -p 8080:8080 exposure-stage4
curl --fail --retry 20 --retry-connrefused --retry-delay 1 http://localhost:8080/health
```

The health endpoint returns HTTP 200 after SQLite initialization. Application
requests use the tokens and deployments supplied to `POST /_test/reset`. The
container runs Python 3.12 with standard-library dependencies and can run without
outbound network access.

Open `http://localhost:8080/dashboard` and enter the ops token supplied to
`POST /_test/reset` or carried forward by `POST /_test/import`. The dashboard
loads its page and current fleet data from the same service.

Stage 4 accepts exports from earlier stages at `POST /_test/import`. Completed
requests keep their original responses. When continuing a Stage 3 export, scans
and `known` queries must be dated on or after the export's last accepted day.

Use `as_of` on a deployment, exposure list, or summary to read end-of-day state
with all currently known information, including late scans. Add `known` to an
exposure list or summary to read the information available at the end of that
day. Both dates must be at or before the current accepted day, and `known` must
be at least `as_of`.

`PORT` defaults to `8080`. For a different container port, pass the same port
as the container side of Docker's `-p` mapping. `DB_PATH` defaults to
`exposure.db` in the working directory (`/app` in the image). The SQLite file
survives stopping and restarting the same container.

To retain the database across container replacement, mount a named volume and
set `DB_PATH` to a file on it when creating the container:

```sh
docker run -d --name exposure-stage4-persistent -p 8081:8080 -v exposure-stage4-data:/data -e DB_PATH=/data/exposure.db exposure-stage4
```

For local development, run `python server.py` from `stage-4` with Python 3.12
or later. The same environment variables apply.
