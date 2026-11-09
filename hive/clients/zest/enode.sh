#!/bin/bash
# The node's enode URL for hive (zest writes it at startup with --p2p.enode-file; the listen
# address is 0.0.0.0, so substitute the container's own IP).
set -e
for _ in $(seq 1 50); do
    [ -s /zest-data/enode ] && break
    sleep 0.1
done
IP=$(hostname -i | awk '{print $1}')
sed "s/@0\.0\.0\.0:/@$IP:/" /zest-data/enode
