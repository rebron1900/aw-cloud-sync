import copy
import hashlib
import http.client
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from aw_cloud_sync.ledger import Ledger
from aw_cloud_sync.protocol import InvalidBatch, validate_batch
from aw_cloud_sync.receiver import DeviceAuth, make_server
from test_ledger import batch

TOKEN = 'synthetic-test-token-not-for-production-1234567890'


class ProtocolTests(unittest.TestCase):
    def test_valid_batch(self):
        self.assertIsNotNone(validate_batch(batch()))

    def test_rejects_invalid_values(self):
        for field, value in [('duration', float('nan')), ('duration', -1),
                             ('timestamp', '2026-11-19T09:00:00'), ('data', [])]:
            with self.subTest(field=field, value=value):
                bad = batch()
                bad['buckets'][0]['events'][0]['event'][field] = value
                with self.assertRaises(InvalidBatch):
                    validate_batch(bad)

    def test_rejects_duplicate_ids_and_booleans(self):
        bad = batch()
        bad['buckets'][0]['events'] *= 2
        with self.assertRaises(InvalidBatch):
            validate_batch(bad)
        for field in ('id', 'revision'):
            bad = batch()
            bad['buckets'][0]['events'][0][field] = True
            with self.assertRaises(InvalidBatch):
                validate_batch(bad)

    def test_rejects_nested_nan_and_reserved_key(self):
        for data in ({'x': [float('inf')]}, {'_aw_cloud_sync': 'spoof'}):
            bad = batch()
            bad['buckets'][0]['events'][0]['event']['data'] = data
            with self.assertRaises(InvalidBatch):
                validate_batch(bad)


class ReceiverTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ledger = Ledger(Path(self.tmp.name) / 'receiver.sqlite')
        auth = DeviceAuth({'pc-a': hashlib.sha256(TOKEN.encode()).hexdigest()})
        self.server = make_server(('127.0.0.1', 0), self.ledger, auth)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.tmp.cleanup()

    def post(self, body=None, token=TOKEN, device='pc-a', raw=None, extra=None):
        connection = http.client.HTTPConnection(*self.server.server_address, timeout=5)
        data = raw if raw is not None else json.dumps(body or batch()).encode()
        headers = {'Authorization': 'Bearer ' + token, 'X-AW-Device': device,
                   'Content-Type': 'application/json'}
        headers.update(extra or {})
        connection.request('POST', '/v1/batches', data, headers)
        response = connection.getresponse()
        status, result = response.status, json.loads(response.read())
        connection.close()
        return status, result

    def test_authenticated_durable_ack_and_retry(self):
        status, result = self.post()
        self.assertEqual(status, 200)
        self.assertEqual(result['state'], 'durably_received')
        self.assertFalse(result['aw_applied'])
        self.assertTrue(self.post()[1]['duplicate'])
        self.assertEqual(len(Ledger(self.ledger.path).snapshot()), 1)

    def test_wrong_token_and_device_rejected(self):
        self.assertEqual(self.post(token='wrong')[0], 401)
        self.assertEqual(self.post(device='pc-b')[0], 401)
        self.assertEqual(self.ledger.snapshot(), [])

    def test_conflict_is_not_ack(self):
        self.post()
        self.assertEqual(self.post(batch(2, 20))[0], 409)

    def test_malformed_and_duplicate_keys_rejected(self):
        self.assertEqual(self.post(raw=b'{')[0], 400)
        self.assertEqual(self.post(raw=b'{"protocol":1,"protocol":1}')[0], 400)
        self.assertEqual(self.ledger.snapshot(), [])

    def test_payload_size_and_content_type(self):
        self.assertEqual(self.post(extra={'Content-Length': str(3 * 1024**2)})[0], 413)
        self.assertEqual(self.post(extra={'Content-Type': 'text/plain'})[0], 415)

    def test_storage_failure_not_acknowledged(self):
        with patch.object(self.ledger, 'accept', side_effect=OSError('synthetic disk failure')):
            self.assertEqual(self.post()[0], 503)
        self.assertEqual(self.ledger.snapshot(), [])


if __name__ == '__main__':
    unittest.main()
