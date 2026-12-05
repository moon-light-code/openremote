#!/bin/sh
set -eu

: "${TURN_REALM:?TURN_REALM must be set}"
: "${TURN_SHARED_SECRET:?TURN_SHARED_SECRET must be set}"
TURN_EXTERNAL_IP="${TURN_EXTERNAL_IP:-}"
TURN_MIN_PORT="${TURN_MIN_PORT:-49152}"
TURN_MAX_PORT="${TURN_MAX_PORT:-49352}"

CONF="/tmp/turnserver.conf"
cp /etc/openremote/turnserver.conf.template "$CONF"

sed -i "s|__TURN_REALM__|$TURN_REALM|g" "$CONF"
sed -i "s|__TURN_SHARED_SECRET__|$TURN_SHARED_SECRET|g" "$CONF"
sed -i "s|__TURN_MIN_PORT__|$TURN_MIN_PORT|g" "$CONF"
sed -i "s|__TURN_MAX_PORT__|$TURN_MAX_PORT|g" "$CONF"

if [ -n "$TURN_EXTERNAL_IP" ]; then
  sed -i "s|__EXTERNAL_IP__|$TURN_EXTERNAL_IP|g" "$CONF"
else
  sed -i "/^external-ip=/d" "$CONF"
fi

exec turnserver -c "$CONF"
