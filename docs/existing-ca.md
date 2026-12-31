# hush under a CA that already exists

hush makes its own root out of a key (`hush ca root`). A site with a CA of its own can put hush under it instead: each node makes a key and a request, the site's CA signs one intermediate certificate per node, and hush issues from that. The site's root key is never seen by hush, and the node's key never leaves the node.

The rules for the certificates are section 5 of [identity-contracts.md](identity-contracts.md).

## 1. The node asks

```
hush ca keygen /etc/hush/node.key > /dev/null
hush ca csr example alpha --key /etc/hush/node.key > node.csr
```

`example` is the trust domain, `alpha` the node. For a CA that signs no Ed25519 keys: `hush ca keygen --alg p256` or `p384`.

The request asks for everything the certificate must carry. The same list goes to stderr, for a CA that fills in the fields itself:

| field | value |
|---|---|
| subject | `serialNumber=alpha`, once; the common name is free |
| basicConstraints | critical, `CA:TRUE, pathlen:0` |
| keyUsage | critical, `keyCertSign`, `cRLSign` |
| nameConstraints | critical, `permitted;URI:example`, no other URI |
| extendedKeyUsage | none, or `serverAuth` and `clientAuth` |

**Whoever signs must know that the request comes from that machine.** The name in the certificate is the node hush will speak for; a request that says `beta` and is signed makes its sender `beta`.

**Every CA above needs room.** A path length of 0 means "signs no CA", so the CA that signs a node needs 1 or more (or none), and one above that 2 or more.

## 2. The CA signs

**openssl** (3.x):

```
openssl x509 -req -in node.csr -CA issuing.pem -CAkey issuing.key \
  -days 365 -copy_extensions copy -out node.pem
```

**step, with the CA's key at hand:**

```
step certificate sign --profile csr --not-after 8760h node.csr root_ca.crt root_ca_key > node.pem
```

The profile `intermediate-ca` will not do: it drops the name constraint. The PKI of `step ca init` has an intermediate with path length 0, so its root has to sign, or a second intermediate with path length 1 under a root with 2.

**step-ca, over the network.** Its intermediate needs path length 1 or more. A provisioner for nodes, with this template, takes the node's name from the token and not from the request:

```
{
  "subject": {"commonName": {{ toJson .Subject.CommonName }}, "serialNumber": {{ toJson .Token.sub }}},
  "keyUsage": ["certSign", "crlSign"],
  "basicConstraints": {"isCA": true, "maxPathLen": 0},
  "nameConstraints": {"critical": true, "permittedURIDomains": ["example"]}
}
```

```
step ca provisioner add hush-nodes --type JWK --create --x509-template node.tpl \
  --x509-max-dur 8784h --x509-default-dur 8760h
step ca sign --token "$(step ca token alpha --provisioner hush-nodes)" node.csr node.pem
```

**Vault** has `sign-intermediate` for this; it was not tried here. Compare what comes back with the table, or let the next step do it.

## 3. The node checks and serves

One file holds the node's certificate first, then the CAs between it and the root, if any. Another holds the root.

```
cat node.pem issuing.pem > chain.pem
hush ca check example alpha --root-cert roots.pem --intermediate-cert chain.pem --intermediate-key node.key
```

It prints the path and how long it lasts, or one sentence that names what is missing. `hush workload serve` takes the same files, makes the same check and does not start with a chain that fails it. One that has merely expired leaves the bundle served and answers requests for certificates with `503`.

NixOS: `services.hush-workload.rootCert`, `intermediateCert` and `intermediateKey`. Give the paths as strings (`"/etc/hush/chain.pem"`), so that a new file needs no rebuild.

### Which root to trust

The bundle's root decides who can make a node. With the root of the whole site, every CA of the site that may sign CAs can. A CA made for hush alone, given as `--root-cert` although it is not self-signed, narrows that to one. hush and go-spiffe take it so; a stock openssl needs `-partial_chain`.

## 4. Renewal

`SIGHUP` (`systemctl reload hush-workload`) reads the roots, the chain and the key again, and nothing of it is used unless all of it is good: a bad set is refused in the log, and hush goes on with what it had. No connection ends. The JWT key is read at the start alone. The NixOS unit hands a new key over on reload too, with systemd 260 or newer; with an older one keep the key, or restart: the socket stays open and callers wait.

**A new intermediate:** write key and chain, reload. Certificates issued before stay good to their end. Leave time: a leaf never outlives the chain it hangs on.

**A new root,** in this order, on every node before the next step:

1. Old and new root in the root file, reload. Wait until every client has fetched the bundle again, 5 minutes for those that follow `spiffe_refresh_hint`. A program that got its bundle as a file needs a new file.
2. The new intermediate under the new root, reload.
3. When the last certificate under the old root has ended, the old root out of the file, reload. SVIDs from the socket live an hour; node leaves can live up to 30 days.

The move from hush's own root to the site's is the same three steps.

## 5. A CA that hands out no CA certificates

Some sites sign leaves and nothing else. hush has nothing built for that. What could be done:

- **hush's own root beside the site's.** It works today. The root is used by the programs that verify with hush's bundle and is installed in no system trust store, so the site's CA is not touched and nothing outside comes to trust it. For most sites this is the answer.
- **hush as a registration authority:** it attests the caller and passes the request to the site's CA, which signs the leaf. Each certificate then needs that CA to be reachable and willing to sign SPIFFE URIs, many times an hour, and the verifier can no longer read the node from the issuer, so one node's credentials at the CA could ask for another's names unless the CA itself checks. That is a new contract.
- **A certificate of the site's CA for each machine, for TLS alone,** with hush's identities as JWT-SVIDs inside. The names stay hush's, the channel is the site's.
