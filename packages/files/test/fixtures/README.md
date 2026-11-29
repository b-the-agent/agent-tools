# Synthetic HTTPS fixture

The certificate and private key in this directory are public test data, not
production credentials. They identify only `127.0.0.1`. Tests trust this
self-signed certificate exclusively in their child process through
`NODE_EXTRA_CA_CERTS`; TLS verification stays enabled.

Never use this key outside disposable loopback tests.
