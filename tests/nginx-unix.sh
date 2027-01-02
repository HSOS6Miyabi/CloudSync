#!/usr/bin/env bash
set -euo pipefail
tmp=$(mktemp -d)
server_pid=""
proxy_pid=""
cleanup() {
    if [[ -n "$proxy_pid" ]]; then kill "$proxy_pid" 2>/dev/null || true; wait "$proxy_pid" 2>/dev/null || true; fi
    if [[ -n "$server_pid" ]]; then kill -TERM "$server_pid" 2>/dev/null || true; wait "$server_pid" 2>/dev/null || true; fi
    rm -rf "$tmp"
}
trap cleanup EXIT
export CLOUDSYNC_TOKEN=nginx-integration-token
export HOME="$tmp/home" XDG_STATE_HOME="$tmp/home"
mkdir -p "$tmp/server" "$tmp/client" "$tmp/home"
printf 'initial\n' > "$tmp/server/hello.txt"
target/release/cloudsync server --desktop-profile nginx-server --processor-family cloudsync --enroll-processor-family --root "$tmp/server" --state "$tmp/server-index" --unix-socket "$tmp/cloudsync.sock" --socket-mode 0600 >"$tmp/server.log" 2>&1 &
server_pid=$!
for i in {1..100}; do [[ -S "$tmp/cloudsync.sock" ]] && break; sleep .1; done
[[ -S "$tmp/cloudsync.sock" ]] || { cat "$tmp/server.log"; exit 1; }
port=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')
cat > "$tmp/nginx.conf" <<EOF
worker_processes 1;
pid $tmp/nginx.pid;
error_log $tmp/nginx-error.log;
events { worker_connections 256; }
http {
  access_log off;
  client_body_temp_path $tmp/body;
  proxy_temp_path $tmp/proxy;
  fastcgi_temp_path $tmp/fastcgi;
  uwsgi_temp_path $tmp/uwsgi;
  scgi_temp_path $tmp/scgi;
  map \$http_upgrade \$connection_upgrade { default upgrade; '' ''; }
  upstream cloudsync { server unix:$tmp/cloudsync.sock; keepalive 16; }
  server {
    listen 127.0.0.1:$port;
    location / {
      proxy_pass http://cloudsync;
      proxy_http_version 1.1;
      proxy_set_header Host \$http_host;
      proxy_set_header Upgrade \$http_upgrade;
      proxy_set_header Connection \$connection_upgrade;
      proxy_buffering off;
      proxy_request_buffering off;
      proxy_read_timeout 120s;
      client_max_body_size 0;
    }
  }
}
EOF
nginx -p "$tmp/" -c "$tmp/nginx.conf" -g 'daemon off;' &
proxy_pid=$!
url="http://127.0.0.1:$port"
for i in {1..100}; do curl -fsS -H "Authorization: Bearer $CLOUDSYNC_TOKEN" "$url/v1/snapshot" > /dev/null 2>&1 && break; sleep .1; done
curl -fsS -H "Authorization: Bearer $CLOUDSYNC_TOKEN" "$url/v1/snapshot"
target/release/cloudsync client --desktop-profile nginx-client --processor-family cloudsync --enroll-processor-family --root "$tmp/client" --state "$tmp/client-index" --server "$url" --once
cmp "$tmp/client/hello.txt" "$tmp/server/hello.txt"
printf 'from client\n' > "$tmp/client/upload.txt"
target/release/cloudsync client --desktop-profile nginx-client --processor-family cloudsync --root "$tmp/client" --state "$tmp/client-index" --server "$url" --once
cmp "$tmp/client/upload.txt" "$tmp/server/upload.txt"
curl -fsS -u "cloudsync:$CLOUDSYNC_TOKEN" -X MKCOL "$url/dav/test/"
curl -fsS -u "cloudsync:$CLOUDSYNC_TOKEN" -T "$tmp/client/upload.txt" "$url/dav/test/dav.txt"
cmp "$tmp/client/upload.txt" "$tmp/server/test/dav.txt"
curl -sS -N --max-time 2 -H "Authorization: Bearer $CLOUDSYNC_TOKEN" "$url/v1/events" > "$tmp/events" || [[ $? -eq 28 ]]
grep -q 'event: change' "$tmp/events"
python3 - "$port" <<'PY'
import base64, os, socket, sys
s=socket.create_connection(("127.0.0.1",int(sys.argv[1])),timeout=5)
key=base64.b64encode(os.urandom(16)).decode()
s.sendall((f"GET /v1/ws HTTP/1.1\r\nHost: 127.0.0.1:{sys.argv[1]}\r\nAuthorization: Bearer {os.environ['CLOUDSYNC_TOKEN']}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
response=b""
while b"\r\n\r\n" not in response:
    data=s.recv(4096)
    assert data
    response+=data
assert response.startswith(b"HTTP/1.1 101"),response
s.close()
PY
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=""
[[ ! -e "$tmp/cloudsync.sock" ]]
