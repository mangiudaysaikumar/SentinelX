# Wazuh Manager Verification

## Verified server facts

- Host: `wazuhserver`
- OS: Ubuntu 26.04.1 LTS (Resolute Raccoon)
- Architecture: `aarch64`
- IPv4: `192.168.64.19`
- CPUs: 4
- Memory: 7.2 GiB
- Swap: 2.4 GiB
- Root disk available: 72 GiB
- Wazuh 5.0.0 packages: manager, indexer, dashboard, and API package reported as present
- Wazuh Manager: active
- Wazuh Indexer: active
- Wazuh Dashboard: active
- Agent listener: `0.0.0.0:1514`
- Enrollment listener: `0.0.0.0:1515`
- Dashboard: `0.0.0.0:443`
- Manager API: loopback only at `127.0.0.1:55000` and `[::1]:55000`
- Indexer: loopback only at `[::ffff:127.0.0.1]:9200`

These facts confirm the services are running and the agent listeners are reachable from the UTM network if routing/firewall policy permits. They do not establish API credentials, TLS trust, agent enrollment, or live telemetry.

## Verification commands

Run on `wazuhserver`:

```sh
/usr/bin/apt-cache policy wazuh-manager wazuh-indexer wazuh-dashboard
sudo systemctl status wazuh-manager wazuh-indexer wazuh-dashboard --no-pager
sudo ss -lntp | grep -E ':(1514|1515|55000|9200|443)\b'

curl -sk -u <WAZUH_INDEXER_USERNAME>:<WAZUH_INDEXER_PASSWORD> \
  https://127.0.0.1:9200/_cluster/health?pretty

curl -k -u <WAZUH_API_USERNAME>:<WAZUH_API_PASSWORD> \
  https://127.0.0.1:55000/security/user/authenticate

curl -sk -u <WAZUH_INDEXER_USERNAME>:<WAZUH_INDEXER_PASSWORD> \
  'https://127.0.0.1:9200/_cat/indices/wazuh-*?v'
```

## Agent verification

Do not register Windows or Kali until the local API and indexer checks succeed.
