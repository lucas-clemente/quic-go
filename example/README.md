# Examples

Run the commands below from the repository root, using a Go version supported by `go.mod`.

## HTTP/3 server and client

Start the example HTTP/3 server:

```sh
go run ./example
```

By default it listens on `localhost:6121`. The `/demo/upload` endpoint accepts file uploads, `/demo/tiles` demonstrates the tile endpoint, and `/<number>` returns deterministic pseudo-random data of the requested size. For example, `/1024` returns 1024 bytes.

In another terminal, request that resource with the example HTTP/3 client:

```sh
go run ./example/client https://localhost:6121/1024
```

The client trusts the test CA used by the example server. Use `-q` to print only the response size, `-insecure` to skip certificate verification, and `-keylog FILE` to write TLS keys for debugging.

To serve a directory instead of the generated responses:

```sh
go run ./example -www ./path/to/www
```

Use `-bind` to change the listen address and `-cert` and `-key` to supply your own TLS certificate and key. The default certificate is intended for local testing only.

## Raw QUIC echo

The echo example starts a QUIC server, opens a client connection to it, and sends one message over a stream:

```sh
go run ./example/echo
```

It listens on `localhost:4242` and uses an ephemeral certificate generated for the example.
