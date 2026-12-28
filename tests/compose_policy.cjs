// Pipe the normalized Compose model into this check. No running service is required.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const config = JSON.parse(fs.readFileSync(0, "utf8").replace(/^\uFEFF/, ""));
const service = config.services.relay;
assert.deepEqual(Object.keys(service.networks), ["relay_only"]);
assert.ok(!service.network_mode);
const bridge = config.networks.relay_only;
assert.equal(bridge.driver, "bridge");
assert.equal(bridge.driver_opts["com.docker.network.bridge.enable_icc"], "false");
assert.equal(bridge.driver_opts["com.docker.network.bridge.host_binding_ipv4"], "127.0.0.1");
const expected = new Map([[8090, 8080], [11080, 14000]]);
for (let port = 14000; port <= 14049; port++) expected.set(port, port);
for (const {host_ip, protocol, published, target} of service.ports) {
  assert.equal(host_ip, "127.0.0.1");
  assert.equal(protocol, "tcp");
  assert.equal(expected.get(Number(published)), target);
  expected.delete(Number(published));
}
assert.equal(expected.size, 0);
process.stdout.write("Dedicated bridge and loopback port map OK\n");
