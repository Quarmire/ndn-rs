# The code of a server that waits to be a Hub

A person rents a server and makes it their Hub. The server makes this code and shows
it; the person pastes it on the device that runs their CA, which dials the server
([ndn-link.md](ndn-link.md) §8.12). `ndn-pair-code` (`HubCode`, `HubProof`) is this
document.

## 1. The text

```text
hub-code = "ndn-hub:" base64url( fields checksum )     ; RFC 4648 §5, no padding
fields   = LinkKey *LinkCandidate *HubHost HubSecret    ; 1 to 8 LinkCandidate and HubHost
checksum = SHA-256("ndn-hub/1 code" || fields)[0..4]
```

| TLV | Type | Value |
|---|---|---|
| `LinkKey` | 0x05B0 | SHA-256 of the server's link key ([invite.md](invite.md) §6.1) |
| `LinkCandidate` | 0x05B2 | an address and port, of kind *advertised* (invite.md §6.1) |
| `HubHost` | 0x0857 | the port (2 octets, big-endian), then a host name in ASCII, 1 to 253 octets |
| `HubSecret` | 0x0855 | `S`: 16 octets, drawn for this code alone |

The code is copied, never typed. A reader passes over white space in it, which a
terminal may put where it breaks a line, and takes the prefix in either case. It
MUST refuse:

- another prefix, or a text over 4096 octets;
- a checksum that doesn't fit, a second `LinkKey` or `HubSecret`, or none;
- an unknown odd type, which says that a newer version made the code. An unknown
  even one is passed over;
- a code in which no address or name is left. Left out are port 0, addresses no
  link is dialed at (invite.md §6.1), and names that aren't host names or that
  end in a number, which is an address written another way.

A refusal never repeats what was pasted. The prefix has a colon and no slash, so no
reader of pairing codes and invitations takes a hub code for one of its own.

## 2. What it says and what it doesn't

It says where to dial, whom to expect there, and `S`. Nothing in it is about the
person: the server doesn't know yet whose it will be. An address or the look-up of a
name only leads somewhere; the key decides who is there. Whoever has the code before
it is used can make the server their own Hub, and nothing else: it is no way into the
person's identity. It is good once, and as long as the server says.

## 3. The proof

Each side proves that it has `S` for one connection. `S` is never sent.

```text
channel = TLS-Exporter("EXPORTER-ndn-link/1 hub", "", 32)      ; RFC 8446 §7.5
K       = HMAC-SHA256(S, "ndn-hub/1 proof key")
proof   = HMAC-SHA256(K, "ndn-hub/1 proof" || D || W || channel || side)
```

`D` and `W` are SHA-256 of the link key of the side that dials and of the server that
waits, as the handshake proved them. `side` is one octet: 1 in the proof of the side
that dials, 2 in the server's. So a proof is good on this connection alone, and the
one side's isn't the other's. A side MUST compare in constant time and MUST NOT say
what was wrong with a proof.
