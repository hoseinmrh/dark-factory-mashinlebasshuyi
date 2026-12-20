# Run Exposure Stage 1

From the `stage-1` directory, build and start the HTTP service with Docker.

```sh
docker build -t exposure-stage-1 . && docker run -d --name exposure-stage-1 -e PORT=8080 -p 8080:8080 exposure-stage-1
```

Check readiness with `curl --fail http://localhost:8080/health`. Initialize teams,
deployments and caller tokens with `POST /_test/reset` before using authenticated
operations. Treat reset and state transfer as harness operations on a private network.

The SQLite database and its write-ahead log live in `/app/data`. Restart the same
container to retain state. To retain state across container replacement, add
`-v exposure-stage-1-data:/app/data` to the initial run command. Stop and start
the container with `docker stop exposure-stage-1` and `docker start exposure-stage-1`.

The service also runs locally with Python 3.12 and no third-party packages.
Run `python -B app.py` from this directory. `PORT` defaults to 8080 and
`EXPOSURE_DB` defaults to `data/exposure.sqlite3`.
