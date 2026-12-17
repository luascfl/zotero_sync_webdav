"""Non-mocked tests for configure_pyzotero_upload_transport against installed pyzotero/httpx."""

import unittest


class PyzoteroUploadTransportTests(unittest.TestCase):
    """Verify upload transport configuration against the real pyzotero.zotero.httpx module."""

    def setUp(self):
        import zotero_sync_webdav as zsync

        self.zsync = zsync
        self.assertTrue(
            hasattr(zsync.zotero, "httpx"),
            "pyzotero.zotero must expose httpx for upload transport patching",
        )
        self.httpx_module = zsync.zotero.httpx

        self._had_connection_error = hasattr(self.httpx_module, "ConnectionError")
        self._orig_connection_error = getattr(self.httpx_module, "ConnectionError", None)
        self._orig_post = self.httpx_module.post
        self._had_patched_flag = hasattr(self.httpx_module, "_zotero_sync_webdav_post_patched")
        self._orig_patched_flag = getattr(
            self.httpx_module, "_zotero_sync_webdav_post_patched", None
        )

        if self._had_connection_error:
            delattr(self.httpx_module, "ConnectionError")
        if self._had_patched_flag:
            delattr(self.httpx_module, "_zotero_sync_webdav_post_patched")

    def tearDown(self):
        self.httpx_module.post = self._orig_post

        if self._had_connection_error:
            self.httpx_module.ConnectionError = self._orig_connection_error
        elif hasattr(self.httpx_module, "ConnectionError"):
            delattr(self.httpx_module, "ConnectionError")

        if self._had_patched_flag:
            self.httpx_module._zotero_sync_webdav_post_patched = self._orig_patched_flag
        elif hasattr(self.httpx_module, "_zotero_sync_webdav_post_patched"):
            delattr(self.httpx_module, "_zotero_sync_webdav_post_patched")

    def test_configure_pyzotero_upload_transport_patches_real_httpx(self):
        self.zsync.configure_pyzotero_upload_transport()

        self.assertTrue(hasattr(self.httpx_module, "ConnectionError"))
        self.assertIs(self.httpx_module.ConnectionError, self.httpx_module.TransportError)
        self.assertTrue(getattr(self.httpx_module, "_zotero_sync_webdav_post_patched", False))
        self.assertTrue(callable(self.httpx_module.post))
        self.assertIsNot(self.httpx_module.post, self._orig_post)
        self.assertEqual(self.httpx_module.post.__name__, "post_with_upload_timeout")

    def test_configure_pyzotero_upload_transport_is_idempotent(self):
        self.zsync.configure_pyzotero_upload_transport()
        wrapped_post = self.httpx_module.post

        self.zsync.configure_pyzotero_upload_transport()
        self.assertIs(self.httpx_module.post, wrapped_post)


if __name__ == "__main__":
    unittest.main()
