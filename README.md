# mtcview

A static HTML and JavaScript viewer for
[Merkle Tree Certificates](https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/)
(draft 09) and the [tiled logs](https://c2sp.org/mtc-tlog) they are issued from.

- Paste a certificate (PEM, base64 or hex) to see a summary, the parsed ASN.1
  and `MTCProof` structure, and the raw bytes. The inclusion proof is evaluated
  and cosignatures are checked against the configured keys. Ordinary X.509
  certificates are parsed too, but their signatures are not checked.
- Browse a log: checkpoint, landmarks, and entries read from the entry bundles.

There is no build step and there are no dependencies. Serve `index.html`,
`style.css` and `js/` from any static host. It needs a browser with ML-DSA in
WebCrypto.

## Configuration

Configuration is a list of lines, editable on the Settings page and saved in
the browser. The default is the `default-config` block in `index.html`; a
`<link rel="mtcview-config" href="...">` there appends a file to it.

| Line | Meaning |
|---|---|
| `loglist <url>` | A [log list](https://witness-network.org/log-list-format/): log keys and origins |
| `cosigner <vkey>` | A witness or mirror cosigner key |
| `cacert <url>` | A PEM Merkle Tree CA certificate, for its cosigner key |
| `ca <url>` | A CA prefix URL; its logs are at `<url>/1`, `<url>/2`, ... |
| `log <url>` | One log's prefix URL |
| `mirror <url>` | A mirror's monitoring prefix; lists the logs from the log lists that it serves |
| `home logs` | Open the log list first instead of the certificate box |

URLs may be relative to the page. To serve the viewer from a CA's prefix URL,
copy the files there and set the default configuration to:

    loglist <url of a log list with the CA's key>
    ca .
    home logs

Logs on another origin must send `Access-Control-Allow-Origin`.

## Development

    python3 -m http.server     # then open http://localhost:8000/
    node --test

Pull requests run the tests. Pushing to `main` runs them again and publishes to
GitHub Pages.
