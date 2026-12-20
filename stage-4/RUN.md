# Run Exposure Stage 4

From the `stage-4` directory, build and start the service with Docker.

```sh
docker build -t exposure-stage-4 . && docker run -d --name exposure-stage-4 -e PORT=8080 -p 8080:8080 exposure-stage-4
```

Check readiness with `curl --fail http://localhost:8080/health`. Initialize teams,
deployments and caller tokens with `POST /_test/reset` before using authenticated
operations. Treat reset and state transfer as harness operations on a private network.
Open `http://localhost:8080/dashboard` and enter an operations token to see the fleet.
To continue a Stage 3 quarter, export it from Stage 3 and import the document into
Stage 4 before opening the dashboard. Late scans and explicit `known` cutoffs
must date from the imported fleet's last accepted day or later.

The SQLite database and its write-ahead log live in `/app/data`. Restart the same
container to retain state. To retain state across container replacement, add
`-v exposure-stage-4-data:/app/data` to the initial run command. Stop and start
the container with `docker stop exposure-stage-4` and `docker start exposure-stage-4`.

The service also runs locally with Python 3.12 and no third-party packages.
Run `python -B app.py` from this directory. `PORT` defaults to 8080 and
`EXPOSURE_DB` defaults to `data/exposure.sqlite3`.
