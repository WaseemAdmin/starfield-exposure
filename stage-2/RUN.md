# Run Exposure Stage 1

From the repository root, build and start the service with Docker:

```sh
docker build -t exposure-stage1 ./stage-1
docker run -d --name exposure-stage1 -e PORT=8080 -p 8080:8080 exposure-stage1
curl --fail --retry 20 --retry-connrefused --retry-delay 1 http://localhost:8080/health
```

The health endpoint returns HTTP 200 after SQLite initialization. Application
requests use the tokens and deployments supplied to `POST /_test/reset`. The
container runs Python 3.12 with standard-library dependencies and can run without
outbound network access.

`PORT` defaults to `8080`. For a different container port, pass the same port
as the container side of Docker's `-p` mapping. `DB_PATH` defaults to
`exposure.db` in the working directory (`/app` in the image). The SQLite file
survives stopping and restarting the same container.

To retain the database across container replacement, mount a named volume and
set `DB_PATH` to a file on it when creating the container:

```sh
docker run -d --name exposure-stage1-persistent -p 8081:8080 -v exposure-stage1-data:/data -e DB_PATH=/data/exposure.db exposure-stage1
```

For local development, run `python server.py` from `stage-1` with Python 3.12
or later. The same environment variables apply.
