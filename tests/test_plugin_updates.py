"""Offline checks for the stable MCP update controls."""

import asyncio
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock

import bridge_mcp_hydra as bridge


class PluginUpdateTests(unittest.TestCase):
    def setUp(self):
        self.instances_patch = patch.dict(bridge.active_instances, {8193: {'url': 'http://localhost:8193'}}, clear=True)
        self.instances_patch.start()
        self.addCleanup(self.instances_patch.stop)

    def response(self, payload):
        response = Mock()
        response.is_redirect = False
        response.json.return_value = payload
        return response

    def test_controls_are_registered_with_usable_tool_schemas(self):
        tools = {tool.name: tool for tool in asyncio.run(bridge.mcp.list_tools())}
        self.assertIn('plugin_update_status', tools)
        self.assertIn('plugin_rollback', tools)
        self.assertIn('path', tools['plugin_update'].inputSchema['required'])
        self.assertIn('wait_seconds', tools['plugin_update'].inputSchema['properties'])

    def test_status_bypasses_normal_api_discovery_during_reload(self):
        with patch.object(bridge, '_get_instance_port', side_effect=AssertionError('must not probe paused APIs')), \
                patch.object(bridge, 'register_instance', side_effect=AssertionError('must not probe paused APIs')), \
                patch.object(bridge.requests, 'request', return_value=self.response({'success': True, 'result': {'paused': True}})) as request:
            self.assertTrue(bridge.plugin_update_status(port=8193)['result']['paused'])
        self.assertEqual(request.call_args.args, ('GET', 'http://localhost:8193/plugin/status'))
        self.assertFalse(request.call_args.kwargs['allow_redirects'])

    def test_update_hashes_local_artifact_and_submits_async_job_once(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact = Path(directory) / 'backend.jar'
            artifact.write_bytes(b'test backend')
            with patch.object(bridge, '_plugin_token', return_value='a' * 64), \
                    patch.object(bridge.requests, 'request', return_value=self.response({'success': True, 'result': {'state': 'queued'}})) as request:
                result = bridge.plugin_update(str(artifact), wait_seconds=5, port=8193)
            self.assertEqual(result['result']['state'], 'queued')
            request.assert_called_once()
            self.assertEqual(request.call_args.args, ('POST', 'http://localhost:8193/plugin/update'))
            self.assertEqual(request.call_args.kwargs['json'], {
                'path': str(artifact), 'sha256': hashlib.sha256(b'test backend').hexdigest(), 'waitSeconds': 5,
            })
            self.assertEqual(request.call_args.kwargs['headers']['X-GhydraMCP-Update-Token'], 'a' * 64)

    def test_rollback_returns_busy_details_without_retrying(self):
        busy = {'success': False, 'error': {'code': 'UPDATE_IN_PROGRESS', 'message': 'busy'}}
        with patch.object(bridge, '_plugin_token', return_value='a' * 64), \
                patch.object(bridge.requests, 'request', return_value=self.response(busy)) as request:
            self.assertEqual(bridge.plugin_rollback(port=8193), busy)
        request.assert_called_once()

    def test_force_can_reload_the_same_artifact(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact = Path(directory) / 'backend.jar'
            artifact.write_bytes(b'backend')
            with patch.object(bridge, '_plugin_token', return_value='a' * 64), \
                    patch.object(bridge.requests, 'request', return_value=self.response({'success': True})) as request:
                self.assertTrue(bridge.plugin_update(str(artifact), force=True, port=8193)['success'])
            self.assertTrue(request.call_args.kwargs['json']['force'])

    def test_remote_control_and_redirects_are_rejected(self):
        with patch.dict(bridge.active_instances, {8193: {'url': 'http://192.0.2.1:8193'}}), \
                patch.object(bridge, '_plugin_token') as token:
            self.assertFalse(bridge.plugin_rollback(port=8193)['success'])
        token.assert_not_called()
        response = self.response({})
        response.is_redirect = True
        with patch.object(bridge.requests, 'request', return_value=response):
            self.assertEqual(bridge.plugin_update_status(port=8193)['error']['code'], 'UPDATE_REDIRECT_REFUSED')

    def test_private_token_discovery_and_permissions(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {}, clear=True):
            token_file = Path(directory) / 'update.token'
            token_file.write_text('b' * 64)
            token_file.chmod(0o600)
            status = {'success': True, 'result': {'tokenFile': str(token_file)}}
            with patch.object(bridge, '_plugin_json_request', return_value=status), \
                    patch.object(bridge.Path, 'home', return_value=Path(directory)):
                self.assertEqual(bridge._plugin_token('http://localhost:8193'), 'b' * 64)
                token_file.chmod(0o644)
                with self.assertRaisesRegex(ValueError, 'private permissions'):
                    bridge._plugin_token('http://localhost:8193')

    def test_token_discovery_cannot_read_arbitrary_files_or_symlinks(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {}, clear=True):
            token_file = Path(directory) / 'update.token'
            target = Path(directory) / 'secret'
            target.write_text('c' * 64)
            target.chmod(0o600)
            token_file.symlink_to(target)
            with patch.object(bridge, '_plugin_json_request', return_value={'success': True, 'result': {'tokenFile': str(token_file)}}), \
                    patch.object(bridge.Path, 'home', return_value=Path(directory)):
                with self.assertRaises(OSError):
                    bridge._plugin_token('http://localhost:8193')
            with patch.object(bridge, '_plugin_json_request', return_value={'success': True, 'result': {'tokenFile': '/etc/passwd'}}):
                with self.assertRaisesRegex(ValueError, 'unexpected token path'):
                    bridge._plugin_token('http://localhost:8193')

    def test_invalid_timeout_and_digest_fail_before_posting(self):
        with patch.object(bridge.requests, 'request') as request:
            self.assertFalse(bridge.plugin_rollback(wait_seconds=301)['success'])
            self.assertFalse(bridge.plugin_update('/missing.jar', wait_seconds=-1)['success'])
        request.assert_not_called()

    def test_missing_discovery_entry_uses_local_control_directly(self):
        with patch.dict(bridge.active_instances, {}, clear=True), \
                patch.object(bridge, 'ghidra_host', 'localhost'), \
                patch.object(bridge, 'register_instance', side_effect=AssertionError('no discovery')), \
                patch.object(bridge.requests, 'request', return_value=self.response({'success': True})) as request:
            self.assertTrue(bridge.plugin_update_status(port=8193)['success'])
        self.assertEqual(request.call_args.args, ('GET', 'http://localhost:8193/plugin/status'))


if __name__ == '__main__':
    unittest.main()
