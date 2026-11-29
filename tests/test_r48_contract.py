"""Exact read contract and wire-level forwarding regressions."""
import gzip
import test_r48_read_proxy as fixtures


class ContractTests(fixtures.ReadProxyCase):
    def test_count_window_reaches_upstream(self):
        query = 'start=2026-11-20T00%3A00%3A00Z&end=2026-11-21T00%3A00%3A00Z'
        status, _, _ = self.get(f'/api/0/buckets/{fixtures.BUCKET_A}/events/count?{query}')
        self.assertEqual(status, 200)
        self.assertIn('start=', self.upstream_paths()[-1])
        self.assertIn('end=', self.upstream_paths()[-1])

    def test_query_forwards_json_content_type(self):
        status, _, _ = self.post('/api/0/query/', body=b'[]')
        self.assertEqual(status, 200)
        self.assertEqual(self.fake.requests[-1]['headers'].get('Content-Type'), 'application/json')

    def test_compressed_bytes_pass_through(self):
        for encoding, payload in [('gzip', gzip.compress(b'example', mtime=0)),
                                  ('br', b'\x0b\x03\x80example\x03')]:
            with self.subTest(encoding=encoding):
                def route(handler, method, path, query, raw):
                    handler.send_response(200)
                    handler.send_header('Content-Encoding', encoding)
                    handler.send_header('Content-Length', str(len(payload)))
                    handler.end_headers()
                    handler.wfile.write(payload)
                self.fake.route = route
                for path in ('/api/0/buckets', f'/api/0/buckets/{fixtures.BUCKET_A}/events'):
                    status, headers, body = self.get(path)
                    self.assertEqual(status, 200)
                    self.assertEqual(headers.get('content-encoding'), encoding)
                    self.assertEqual(body, payload)

    def test_unscoped_bucket_list_streams_over_buffer_cap(self):
        payload = b' ' * (4 * 1024 * 1024 + 1)
        self.fake.route = lambda handler, *args: handler._reply(200, payload)
        status, _, body = self.get('/api/0/buckets')
        self.assertEqual(status, 200)
        self.assertEqual(body, payload)


class ScopedEncodingTests(fixtures.ReadProxyCase):
    reader_buckets = [fixtures.BUCKET_A]

    def test_compressed_bucket_list_has_explicit_error(self):
        self.fake.route = lambda handler, *args: handler._reply(
            200, fixtures.canonical(fixtures.BUCKETS), compress=True)
        status, _, body = self.get('/api/0/buckets')
        self.assertEqual(status, 502)
        self.assertIn(b'identity encoding', body)
        self.assertEqual(self.proxy.snapshot()['last_error'].split()[0], 'upstream-encoding')
