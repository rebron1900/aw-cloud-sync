"""Regression checks for read-proxy ingress integration."""
import json

import test_r48_read_proxy as fixtures
from test_r48_read_proxy import DEVICE_TOKEN, READER_TOKEN, http_request


class ReceiverRegressionTests(fixtures.ReceiverIntegrationTests):
    def test_device_upload_bad_identity_stays_401(self):
        for path in ('/v1/batches', '/v1/settings'):
            for headers in ({}, {'X-AW-Device': 'missing-device'}):
                with self.subTest(path=path, headers=headers):
                    status, _, body = http_request(
                        self.base, 'POST', path, token=DEVICE_TOKEN,
                        body=b'{}', headers={'Content-Type': 'application/json', **headers})
                    self.assertEqual(status, 401)
                    self.assertEqual(json.loads(body), {'error': 'unauthorized'})

    def test_head_healthz_is_public_and_empty(self):
        status, headers, body = http_request(self.base, 'HEAD', '/healthz', token=None)
        self.assertEqual(status, 200)
        self.assertEqual(body, b'')
        self.assertGreater(int(headers['content-length']), 0)

    def test_opted_in_device_has_expensive_request_slots(self):
        self.proxy._allow_device_read = True
        status, _, body = http_request(self.base, 'GET', '/api/0/export', token=DEVICE_TOKEN)
        self.assertEqual(status, 200, body[:200])

    def test_reader_upload_still_forbidden_with_unknown_device(self):
        status, _, _ = http_request(
            self.base, 'POST', '/v1/batches', token=READER_TOKEN,
            body=b'{}', headers={'Content-Type': 'application/json', 'X-AW-Device': 'missing-device'})
        self.assertEqual(status, 403)
