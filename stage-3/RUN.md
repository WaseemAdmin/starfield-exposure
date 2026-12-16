# Run Exposure Stage 3

From the repository root, build and start the service with Docker:

```sh
docker build -t exposure-stage3 ./stage-3
docker run -d --name exposure-stage3 -e PORT=8080 -p 8080:8080 exposure-stage3
curl --fail --retry 20 --retry-connrefused --retry-delay 1 http://localhost:8080/health
```

The health endpoint returns HTTP 200 after SQLite initialization. Application
requests use the tokens and deployments supplied to `POST /_test/reset`. The
container runs Python 3.12 with standard-library dependencies and can run without
outbound network access.

Open `http://localhost:8080/dashboard` and enter the ops token supplied to
`POST /_test/reset` or carried forward by `POST /_test/import`. The dashboard
loads its page and current fleet data from the same service.

Stage 3 accepts Stage 1 and Stage 2 exports at `POST /_test/import`. Imported
releases have empty dependency lists and completed requests keep their original
responses. Use `as_of` on a deployment, exposure list, or summary to read the
end-of-day state. The day must be at or before the service's current accepted
day. When continuing a Stage 2 export, the export's last accepted day is the
earliest available day.

`PORT` defaults to `8080`. For a different container port, pass the same port
as the container side of Docker's `-p` mapping. `DB_PATH` defaults to
`exposure.db` in the working directory (`/app` in the image). The SQLite file
survives stopping and restarting the same container.

To retain the database across container replacement, mount a named volume and
set `DB_PATH` to a file on it when creating the container:

```sh
docker run -d --name exposure-stage3-persistent -p 8081:8080 -v exposure-stage3-data:/data -e DB_PATH=/data/exposure.db exposure-stage3
```

For local development, run `python server.py` from `stage-3` with Python 3.12
or later. The same environment variables apply.
