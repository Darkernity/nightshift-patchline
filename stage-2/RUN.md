# Exposure stage 1

From this folder, build the image and start a local service.

```sh
docker build -t exposure-s1 . && docker run -d --name exposure-s1 -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-s1
```

`curl -fsS http://127.0.0.1:8080/health` returns HTTP 200 when journal recovery is complete. The image needs no network access to start or serve requests. Change both the port mapping and `PORT` to listen on another port.

The test-only reset, import and export routes are unauthenticated. Keep the port private. Initialize teams, deployments and tokens with `POST /_test/reset` before sending authenticated requests. Exports contain all token history and should be handled as secrets.

The service commits commands and their original responses to SQLite on disk before replying. It serializes requests, rebuilds the inventory from the committed journal on startup and keeps retry keys tied to caller identities. `docker restart exposure-s1` preserves the journal. For persistence across container removal, add a Docker volume with `-v exposure-data:/data` to the run command.

The planner evaluates newer releases where the set of applicable advisories changes. It ranks the net reduction in exposure cost, accounting for priority, likelihood of exploitation, upcoming deadlines and the wait until the next maintenance window. Only a subsequent scan changes the installed inventory.

For a disposable test instance, run `python3 -B -m unittest -v` from this directory with Python 3.11 or later. The API tests use `BASE_URL` (default `http://localhost:8080`) and replace the instance's data. Remove the test container with `docker rm -f exposure-s1`.
