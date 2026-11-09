#!/bin/bash

# Startup script of the zest hive client.
#
# Files hive may provide:
#  - /genesis.json   chain config + alloc (mandatory; the `config` is rebuilt from HIVE_* below)
#  - /chain.rlp      blocks to import before starting (optional)
#  - /blocks/*.rlp   more blocks, imported in numeric order after chain.rlp (optional)
#
# Environment (see mapper.jq for the fork variables):
#  - HIVE_CHAIN_ID, HIVE_FORK_* (block forks: only kept for the fork id), HIVE_SHANGHAI_TIMESTAMP,
#    HIVE_CANCUN_TIMESTAMP, HIVE_PRAGUE_TIMESTAMP, HIVE_OSAKA_TIMESTAMP, HIVE_BPO{1..5}_TIMESTAMP,
#    HIVE_*_BLOB_{TARGET,MAX,BASE_FEE_UPDATE_FRACTION}, HIVE_TERMINAL_TOTAL_DIFFICULTY
#  - HIVE_LOGLEVEL 0..5
#  - HIVE_NETWORK_ID, HIVE_BOOTNODE: devp2p (zest dials out only unless --p2p.listen is given)
#
# zest implements Shanghai and later (the genesis must be at Shanghai or later); pre-merge
# chains, Amsterdam, clique mining and GraphQL are not supported (WebSocket RPC: 8546).

set -e

zest=/usr/local/bin/zest
DATADIR=/zest-data
mkdir -p "$DATADIR"

case "$HIVE_LOGLEVEL" in
    0|1) LEVEL=error ;;
    2)   LEVEL=warn ;;
    3)   LEVEL=info ;;
    4)   LEVEL=debug ;;
    5)   LEVEL=trace ;;
    *)   LEVEL=info ;;
esac

# The chain config from the HIVE_* variables (same mapper as the reth / ethrex clients).
mv /genesis.json /genesis-input.json
jq -f /mapper.jq /genesis-input.json > /genesis.json
echo "Supplied genesis config:"
jq -c '.config' /genesis.json

# Engine API JWT secret: the one hive's simulators use.
echo -n "7365637265747365637265747365637265747365637265747365637265747365" > /jwt.secret

COMMON="--datadir $DATADIR --genesis /genesis.json --log.level $LEVEL --db.sync none"

# Imports (some blocks are meant to fail: never abort here).
set +e
if [ -f /chain.rlp ]; then
    echo "Importing /chain.rlp"
    $zest import $COMMON /chain.rlp
else
    echo "Warning: chain.rlp not found."
fi
if [ -d /blocks ]; then
    BLOCKS=$(ls /blocks/*.rlp 2>/dev/null | sort -V)
    if [ -n "$BLOCKS" ]; then
        echo "Importing $(echo "$BLOCKS" | wc -l) block files from /blocks"
        $zest import $COMMON $BLOCKS
    fi
fi
set -e

FLAGS="$COMMON --allow-non-loopback"
FLAGS="$FLAGS --http.addr 0.0.0.0 --http.port 8545"
FLAGS="$FLAGS --ws.addr 0.0.0.0 --ws.port 8546"
FLAGS="$FLAGS --authrpc.addr 0.0.0.0 --authrpc.port 8551 --authrpc.jwtsecret /jwt.secret"
FLAGS="$FLAGS --status-secs 0"

# devp2p: only when the simulation names a network (the devp2p / sync simulators set
# HIVE_NETWORK_ID). Then the inbound listener is on — inside hive's docker network only (no
# port is published) — and discovery off; otherwise p2p stays off.
if [ "$HIVE_NETWORK_ID" != "" ]; then
    FLAGS="$FLAGS --p2p on --networkid $HIVE_NETWORK_ID --discovery off"
    FLAGS="$FLAGS --p2p.listen 0.0.0.0:30303 --p2p.enode-file $DATADIR/enode"
    # The simulators connect from hive's docker network (private addresses), several at once.
    FLAGS="$FLAGS --p2p.allow-private-inbound --p2p.max-per-ip 16"
    # LargeTxRequest pools 2,000 txs of one sender (geth has no hard per-sender cap).
    FLAGS="$FLAGS --txpool.accountslots 4096"
    if [ "$HIVE_BOOTNODE" != "" ]; then
        FLAGS="$FLAGS --bootnodes $HIVE_BOOTNODE"
    fi
else
    FLAGS="$FLAGS --p2p off"
fi

echo "Running zest with flags: $FLAGS"
exec $zest $FLAGS
