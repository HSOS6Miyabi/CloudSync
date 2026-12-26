import importlib.util
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("check_release_transport", Path(__file__).resolve().parents[1] / "scripts" / "check_release_transport.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class ReleaseTransportTests(unittest.TestCase):
    def test_all_three_compiled_capabilities(self):
        module.validate_capabilities(b'{"webdav_http2":true,"webdav_http3":true,"webdav_tls_ca":true}')

    def test_missing_disabled_and_nonboolean_rejected(self):
        for raw in (
            b'{"webdav_http2":true,"webdav_http3":false,"webdav_tls_ca":true}',
            b'{"webdav_http2":true,"webdav_tls_ca":true}',
            b'{"webdav_http2":true,"webdav_http3":"true","webdav_tls_ca":true}',
            b'{"webdav_http2":true,"webdav_http3":1,"webdav_tls_ca":true}',
            b'{"webdav_http2":false,"webdav_http3":true,"webdav_tls_ca":true}',
            b'{"webdav_http2":true,"webdav_http3":true,"webdav_tls_ca":false}',
        ):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                module.validate_capabilities(raw)

    def test_malformed_duplicate_or_oversized_rejected(self):
        for raw in (b'[]', b'not json', b'{}\n{}', b'{"webdav_http3":false,"webdav_http3":true}', b' ' * 65537):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                module.validate_capabilities(raw)


if __name__ == "__main__":
    unittest.main()
