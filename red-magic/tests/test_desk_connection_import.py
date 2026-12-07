"""Execute the delivered local-only workspace importer, without a browser claim."""
import json
from pathlib import Path
import shutil
import subprocess
import unittest


RESOURCE = Path(__file__).resolve().parents[1] / "integrations/cc_desk/red_magic_connection.mjs"
NODE = shutil.which("node")


@unittest.skipUnless(NODE, "Node.js is required for delivered connection-import JavaScript")
class DeskConnectionImportTests(unittest.TestCase):
    def run_js(self, body):
        prefix = """
import assert from 'node:assert/strict';
const {parseConnection, createConnectionImporter, MAX_CONNECTION_BYTES} = await import(MODULE);
const good = {schema: 1, kind: 'red-magic-desk', customer_id: 'alice', binding_id: 'alice-workspace',
  workspace_url: 'https://alice.example.com', workspace_token: 'w'.repeat(64),
  audit_portal_url: 'https://audit.example.com', note: '客户本人持有。'};
const location = 'https://alice.example.com/';
const bytes = (value) => new TextEncoder().encode(typeof value === 'string' ? value : JSON.stringify(value)).buffer;
const file = (value) => { const data = bytes(value); return {size: data.byteLength, arrayBuffer: async () => data}; };
const deferred = () => { let resolve, reject; const promise = new Promise((a, b) => {resolve = a; reject = b;}); return {promise, resolve, reject}; };
function harness(url = location) {
  const events = [], result = {url, events};
  result.importer = createConnectionImporter({currentLocation: () => result.url,
    onStart: () => events.push(['start']), onComplete: (value) => events.push(['complete', value]),
    onError: (message) => events.push(['error', message]), onFinish: () => events.push(['finish'])});
  return result;
}
""".replace("MODULE", json.dumps(RESOURCE.as_uri()))
        result = subprocess.run([NODE, "--input-type=module", "-"], input=prefix + body,
                                text=True, capture_output=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr[-6000:])

    def test_valid_file_exposes_only_workspace_token_and_labels(self):
        self.run_js("""
const result = parseConnection(JSON.stringify(good), location);
assert.deepEqual(result, {token: good.workspace_token, customerId: 'alice', bindingId: 'alice-workspace', workspaceOrigin: good.workspace_url});
assert.equal(Object.hasOwn(result, 'audit_portal_url'), false);
assert.equal(Object.hasOwn(result, 'note'), false);
""")

    def test_loopback_and_ipv6_audit_export_are_supported(self):
        self.run_js("""
const result = parseConnection(JSON.stringify({...good, workspace_url: 'http://127.0.0.1:17877/',
 audit_portal_url: 'http://[::1]:17645'}), 'http://127.0.0.1:17877/');
assert.equal(result.workspaceOrigin, 'http://127.0.0.1:17877');
""")

    def test_wrong_kind_missing_fields_and_service_secrets_rejected(self):
        self.run_js("""
for (const value of [{...good, kind: 'red-magic-audit-ingest'}, {...good, ingest_token: 'secret'},
 {...good, api_key: 'sk-ant-secret'}, {...good, schema: true}, {...good, schema: 2}]) {
 assert.throws(() => parseConnection(JSON.stringify(value), location), /连接文件无效/);
}
for (const field of Object.keys(good).filter((key) => key !== 'note')) {
 const value = {...good}; delete value[field];
 assert.throws(() => parseConnection(JSON.stringify(value), location));
}
""")

    def test_duplicate_and_escaped_duplicate_keys_rejected(self):
        self.run_js(r"""
const text = JSON.stringify(good);
for (const addition of ['"workspace_token":"other",', '"workspace_\u0074oken":"other",']) {
 assert.throws(() => parseConnection('{' + addition + text.slice(1), location), /连接文件无效/);
}
""")

    def test_arrays_nested_values_and_trailing_data_rejected(self):
        self.run_js("""
for (const text of ['[]', 'null', JSON.stringify([good]), JSON.stringify({...good, note: {nested: true}}),
 JSON.stringify(good) + '{}', JSON.stringify(good).slice(0, -1) + ',}', '\\uFEFF' + JSON.stringify(good)]) {
 assert.throws(() => parseConnection(text, location), /连接文件无效/);
}
""")

    def test_bad_identifiers_and_credentials_never_escape_error(self):
        self.run_js("""
for (const key of ['customer_id', 'binding_id', 'workspace_token']) {
 for (const value of ['', '../secret', '\\nsecret', '<script>', 12, null, 'x'.repeat(513)]) {
  assert.throws(() => parseConnection(JSON.stringify({...good, [key]: value}), location), /连接文件无效/);
 }
}
""")

    def test_other_origin_and_port_rejected_without_redirect(self):
        self.run_js("""
for (const url of ['https://other.example.com', 'https://alice.example.com:8443', 'http://127.0.0.1:17878']) {
 assert.throws(() => parseConnection(JSON.stringify(good), url), /另一个工作区地址/);
}
""")

    def test_unsafe_url_spellings_and_secret_components_rejected(self):
        self.run_js("""
for (const url of ['javascript:alert(1)', 'http://alice.example.com', 'https://user:pass@alice.example.com',
 'https://alice.example.com/path', 'https://alice.example.com/?key=secret', 'https://alice.example.com/#secret',
 'https://alice.example.com:8443', 'https://alice.example.com\\\\@other.example.com',
 'http://2130706433:17877', 'http://127.1:17877', 'http://127.0.0.1:80', ' https://alice.example.com']) {
 assert.throws(() => parseConnection(JSON.stringify({...good, workspace_url: url}), location), /连接文件无效/);
}
""")

    def test_oversized_and_empty_files_are_not_read(self):
        self.run_js("""
for (const size of [0, -1, MAX_CONNECTION_BYTES + 1, '12', true, 12.5]) {
 const h = harness(); let reads = 0;
 await h.importer.read({size, arrayBuffer: async () => {reads++; return bytes(good);}});
 assert.equal(reads, 0); assert.deepEqual(h.events.map((e) => e[0]), ['start', 'error', 'finish']);
 assert.equal(h.importer.pending, false);
}
""")

    def test_declared_size_and_invalid_utf8_rejected(self):
        self.run_js("""
for (const selected of [{...file(good), size: 4}, {size: 2, arrayBuffer: async () => new Uint8Array([0xc0, 0xff]).buffer},
 {size: 2, arrayBuffer: async () => 'xx'}]) {
 const h = harness(); await h.importer.read(selected);
 assert.deepEqual(h.events.map((e) => e[0]), ['start', 'error', 'finish']);
}
""")

    def test_limit_counts_utf8_bytes_instead_of_character_count(self):
        self.run_js("""
const text = JSON.stringify({...good, note: '界'.repeat(6000)});
assert.ok(text.length < MAX_CONNECTION_BYTES);
assert.throws(() => parseConnection(text, location), /连接文件无效/);
""")

    def test_cancel_during_file_read_ignores_late_success(self):
        self.run_js("""
const h = harness(), d = deferred(), data = bytes(good);
const reading = h.importer.read({size: data.byteLength, arrayBuffer: () => d.promise});
assert.equal(h.importer.pending, true); h.importer.cancel(); d.resolve(data); await reading;
assert.deepEqual(h.events.map((e) => e[0]), ['start', 'finish']); assert.equal(h.importer.pending, false);
""")

    def test_cancel_during_file_read_ignores_late_failure(self):
        self.run_js("""
const h = harness(), d = deferred();
const reading = h.importer.read({size: 32, arrayBuffer: () => d.promise});
h.importer.cancel(); d.reject(new Error('private-file-content')); await reading;
assert.deepEqual(h.events.map((e) => e[0]), ['start', 'finish']);
""")

    def test_unmounted_view_receives_no_completion_callback(self):
        self.run_js("""
const h = harness(), d = deferred(), data = bytes(good);
const reading = h.importer.read({size: data.byteLength, arrayBuffer: () => d.promise});
h.importer.cancel(false); d.resolve(data); await reading;
assert.deepEqual(h.events, [['start']]);
""")

    def test_newer_selected_file_wins_over_late_older_file(self):
        self.run_js("""
const h = harness(), d = deferred(), data = bytes(good);
const first = h.importer.read({size: data.byteLength, arrayBuffer: () => d.promise});
await h.importer.read(file({...good, workspace_token: 'n'.repeat(64), customer_id: 'new'}));
d.resolve(data); await first;
const completions = h.events.filter((e) => e[0] === 'complete'); assert.equal(completions.length, 1);
assert.equal(completions[0][1].customerId, 'new'); assert.equal(completions[0][1].token, 'n'.repeat(64));
assert.equal(h.events.filter((e) => e[0] === 'finish').length, 1);
""")

    def test_origin_change_while_reading_cannot_fill_credentials(self):
        self.run_js("""
const h = harness(), d = deferred(), data = bytes(good);
const reading = h.importer.read({size: data.byteLength, arrayBuffer: () => d.promise});
h.url = 'https://another.example.com/'; d.resolve(data); await reading;
assert.deepEqual(h.events.map((e) => e[0]), ['start', 'error', 'finish']);
""")

    def test_file_exception_is_redacted_even_when_it_mimics_validation(self):
        self.run_js("""
const h = harness();
await h.importer.read({size: 32, arrayBuffer: async () => {throw new Error('此文件属于另一个工作区地址。private-file-content');}});
assert.equal(JSON.stringify(h.events).includes('private-file-content'), false);
assert.match(h.events.find((e) => e[0] === 'error')[1], /连接文件无效/);
""")

    def test_import_has_no_network_navigation_or_persistent_storage(self):
        self.run_js("""
for (const name of ['fetch', 'XMLHttpRequest', 'localStorage', 'sessionStorage', 'indexedDB', 'window', 'document']) {
 Object.defineProperty(globalThis, name, {get() {throw new Error('Forbidden external effect: ' + name);}});
}
const h = harness(); const returned = await h.importer.read(file(good));
assert.equal(returned, undefined);
assert.deepEqual(h.events.map((e) => e[0]), ['start', 'complete', 'finish']);
assert.deepEqual(Object.keys(h.importer).sort(), ['cancel', 'pending', 'read']);
""")


if __name__ == "__main__":
    unittest.main()
