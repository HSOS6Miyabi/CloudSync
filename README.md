# CloudSync

CloudSync synchronizes ordinary filesystem directories using a native Go executable. Both peers maintain their current files in their selected workspace, with transactional metadata in a separate bbolt index.

## Build

Install Go 1.25 or newer, then run:

    go mod tidy
    go build -trimpath -o cloudsync .

## Run

Set the same randomly generated secret, at least 16 characters, in the environment of the server and authorized clients:

    export CLOUDSYNC_TOKEN='replace-with-a-random-secret'
    ./cloudsync server --root /srv/projects --state /var/lib/cloudsync/project --listen 127.0.0.1:8080
    ./cloudsync client --root /home/user/projects --state /home/user/.local/state/cloudsync/project --server https://sync.example.com

Use --once for a single reconciliation pass, --notify websocket for WebSocket notifications, or --notify poll for HTTP-only synchronization. The default notification transport is SSE; periodic synchronization also works without notifications.

On 64-bit Windows, --cloud-files enables Cloud Filter placeholder creation and range hydration. Use an NTFS directory that is not already another provider's sync root. Keep the client running when opening remote-only files.

The native protocol uses HTTP requests for index changes and data, and SSE or WebSocket only for change notifications. HTTP/1.1 is supported. Native clients never use WebDAV.

## WebDAV

Connect to /dav/ with username cloudsync and the configured secret as the password. WebDAV requests and native protocol mutations share the server's filesystem and lock manager.

## Reverse proxy

Terminate TLS at a reverse proxy. With nginx, for a dedicated hostname:

    map $http_upgrade $connection_upgrade {
        default upgrade;
        '' close;
    }
    server {
        listen 443 ssl;
        server_name sync.example.com;
        ssl_certificate /path/to/fullchain.pem;
        ssl_certificate_key /path/to/privkey.pem;
        location / {
            proxy_pass http://127.0.0.1:8080;
            proxy_http_version 1.1;
            proxy_set_header Host $host;
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection $connection_upgrade;
            proxy_buffering off;
            proxy_request_buffering off;
            proxy_read_timeout 120s;
            client_max_body_size 0;
        }
    }

Protect the token and state database. Use one dedicated state directory per workspace and per client. Back up the workspace and index together. The hidden .cloudsync-work directory holds staging and retained ordinary files; exclude it from external synchronization.

## Tests

    go test -race ./...
    go test -run '^$' -bench BenchmarkManifest

On a Windows machine with the Cloud Filter driver enabled, set CLOUDSYNC_CFAPI_TEST=1 and run the integration tests.
