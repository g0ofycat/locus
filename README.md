# locus

Terminal based Chat-room

## includes

- **zstd msg compression**

- **aes-256-gcm encryption**

- **authenticated ECDH+PSK handshake (LOCUS_PSK)**

- **text formatting**

- **msg replying**

- **uploadable files**

## usage

Both the server and client require a shared pre-shared key in `LOCUS_PSK`.
The key must match on both sides.

```bash
# server
export LOCUS_PSK='your-shared-secret'
./build/locus_server

# client
export LOCUS_PSK='your-shared-secret'
./build/locus_client <host> <username> [port]
```

For file uploads, the local proxy serves files only from `LOCUS_UPLOAD_DIR`
(default: current working directory). The proxy binds to `127.0.0.1` and share
links are localhost-only, nonce-protected, and time-limited.
