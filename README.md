# Tonnet Messenger

Tonnet Messenger is an open-source messaging protocol built on TON QUIC. It supports self-hosted public rooms with verifiable message history and end-to-end encrypted direct messages that recipients can pick up when they come back online.

## Overview

**Identity and discovery:** Users and rooms are identified by public keys and can link a `.ton` or `.t.me` name through TON DNS. Clients find nodes through the TON DHT and authenticate connections with Ed25519 keys. Messages are sent and stored off-chain.

**Public rooms:** Each room has one sequencer. It enforces the room’s posting rules, orders events, and signs the history. Clients and replicas verify that history independently. To join a room, use its public key or linked name.

**Direct messages:** DMs don’t require joining a room. The sender encrypts and signs the message on their device. Relays can see routing metadata, but not the message contents. They hold the encrypted message until the recipient acknowledges it or it expires.

## Quick start

Run these commands from the repository root with Go 1.26.7 or later.

### Client

Build and open the interactive client. You don’t need to run your own server.

```sh
go build -o tonnet-messenger ./cmd/tonnet-messenger
./tonnet-messenger
```

- **Join a room:** Choose **Join a room** and enter the room’s public key or linked name.
- **Send a direct message:** Choose **Direct messages → New conversation** and enter the recipient’s public key or linked name. To share your own key, open **My identity**.

### Server

To host a public room, allow inbound UDP on port `17400` on a host with a public IP.

1. Build the server and create a room in a new state directory.

   ```sh
   go build -o tonnet-messenger-server ./cmd/tonnet-messenger-server
   ./tonnet-messenger-server room create --state ./room-state --name "My room"
   ```

2. Start the server. Replace `ROOM_KEY` with the public key printed on the `✓ room` line and `PUBLIC_IP` with your host’s public IP.

   ```sh
   ./tonnet-messenger-server serve --state ./room-state --sequencer ROOM_KEY \
     --advertise PUBLIC_IP:17400
   ```

3. Share the public room key with anyone you want to invite. Keep `./room-state` private and reuse it when restarting: it contains the room’s keys and history.

Add `--dm` to `serve` if you also want to run a free relay for encrypted direct messages.

## Reference

[Protocol specification](PROTOCOL.md) | [MIT license](LICENSE)
