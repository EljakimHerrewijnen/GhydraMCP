"""Offline checks for save commands, target selection, and partial failures."""

import json
import asyncio
import unittest
from unittest.mock import patch

from click.testing import CliRunner
import requests

import bridge_mcp_hydra as bridge
from ghydra.cli.main import cli
from ghydra.client.http_client import GhidraHTTPClient
from ghydra.client.exceptions import GhidraAPIError
from ghydra.config import GhidraConfig


class ProgramCommandTests(unittest.TestCase):
    def setUp(self):
        self.port_patch = patch.object(bridge, '_get_instance_port', return_value=8193)
        self.port_patch.start()
        self.addCleanup(self.port_patch.stop)

    def test_save_encodes_entire_project_program_id(self):
        with patch.object(bridge, 'safe_post', return_value={'success': True, 'result': {}}) as post:
            bridge.programs_save('Project:/nested/image + name')
        post.assert_called_once_with(8193, 'programs/Project%3A%2Fnested%2Fimage%20%2B%20name/save', {})

    def test_save_defaults_to_api_working_program(self):
        payload = {'success': True, 'result': {'programId': 'P:/sample.bin', 'saved': True}}
        with patch.object(bridge, 'safe_post', return_value=payload) as post:
            self.assertEqual(json.loads(bridge.programs_save()), payload)
        post.assert_called_once_with(8193, 'program/save', {})

    def test_open_is_quiet_and_activation_is_explicit(self):
        with patch.object(bridge, 'safe_post', return_value={'success': True}) as post:
            bridge.project_open_file('/image')
            post.assert_called_with(8193, 'project/open', {'path': '/image', 'activate': False})
            bridge.project_open_file('/image', activate=True)
            post.assert_called_with(8193, 'project/open', {'path': '/image', 'activate': True})

    def test_partial_saveall_details_survive_mcp_text_formatting(self):
        response = {'success': False, 'result': {'saved': 1, 'failed': 1, 'programs': [
            {'programId': 'P:/busy', 'status': 'failed', 'error': {'code': 'PROGRAM_BUSY'}}]},
            'error': {'code': 'SAVE_ALL_INCOMPLETE', 'message': 'Some saves failed'}}
        with patch.object(bridge, 'get_instance_url', return_value='http://example.invalid:8193'), \
                patch.object(bridge.requests, 'request') as post:
            post.return_value.status_code = 207
            post.return_value.json.return_value = response
            output = json.loads(bridge.programs_saveall())
        self.assertEqual(output['result']['programs'][0]['error']['code'], 'PROGRAM_BUSY')
        post.assert_called_once()
        self.assertEqual(post.call_args.args, ('POST', 'http://example.invalid:8193/programs/saveall'))
        self.assertEqual(post.call_args.kwargs['json'], {})
        self.assertFalse(output['success'])
        self.assertEqual(output['result']['saved'], 1)

    def test_save_errors_reach_the_client(self):
        payload = {'success': False, 'error': {'code': 'PROGRAM_BUSY', 'message': 'Busy'}}
        with patch.object(bridge, 'safe_post', return_value=payload):
            self.assertEqual(json.loads(bridge.programs_save()), payload)

    def test_save_reports_timeout_without_retry(self):
        with patch.object(bridge, 'get_instance_url', return_value='http://example.invalid:8193'), \
                patch.object(bridge.requests, 'request', side_effect=requests.Timeout) as request:
            result = json.loads(bridge.programs_save())
        request.assert_called_once()
        self.assertEqual(request.call_args.kwargs['timeout'], bridge.DEFAULT_TIMEOUT)
        self.assertEqual(result['error']['code'], 'REQUEST_TIMEOUT')

    def test_save_tools_are_registered(self):
        names = {tool.name for tool in asyncio.run(bridge.mcp.list_tools())}
        self.assertTrue({'programs_save', 'programs_saveall'}.issubset(names))

    def test_cli_save_alias_and_encoded_id(self):
        with patch('ghydra.cli.main.ConfigManager.load', return_value=GhidraConfig()), \
                patch('ghydra.cli.main.GhidraHTTPClient') as client:
            client.return_value.post.return_value = {'success': True, 'result': {'status': 'saved'}}
            result = CliRunner().invoke(cli, ['save', '--program-id', 'P:/nested/image'])
            self.assertEqual(result.exit_code, 0, result.output)
            client.return_value.post.assert_called_once_with('programs/P%3A%2Fnested%2Fimage/save', json_data={})

    def test_partial_saveall_reaches_cli_and_sets_failure_exit(self):
        response = requests.Response()
        response.status_code = 207
        payload = {'success': False, 'result': {'saved': 1, 'failed': 1},
                   'error': {'code': 'SAVE_ALL_INCOMPLETE', 'message': 'Some saves failed'}}
        response._content = json.dumps(payload).encode()
        with GhidraHTTPClient() as client:
            with self.assertRaises(GhidraAPIError) as caught:
                client._handle_response(response)
        self.assertEqual(caught.exception.response_data, payload)
        with patch('ghydra.cli.main.ConfigManager.load', return_value=GhidraConfig()), \
                patch('ghydra.cli.main.GhidraHTTPClient') as client:
            client.return_value.post.side_effect = caught.exception
            result = CliRunner().invoke(cli, ['saveall'])
        self.assertEqual(result.exit_code, 1)
        self.assertEqual(json.loads(result.output)['result']['saved'], 1)

    def test_gui_optin_only_applies_to_selected_instance_writes(self):
        with patch.dict(bridge.active_instances, {8193: {'file': 'image', 'project': 'P'}}, clear=True), \
                patch.object(bridge, 'get_instance_url', return_value='http://localhost:8193'), \
                patch.object(bridge.requests, 'request') as request:
            request.return_value.json.return_value = {'success': True}
            bridge.instances_use(8193, allow_gui_changes=True)
            bridge.safe_post(8193, 'data/ensure', {})
            self.assertEqual(request.call_args.kwargs['params'], {'allowGui': 'true'})
            bridge.safe_get(8193, 'program')
            self.assertIsNone(request.call_args.kwargs['params'])
            bridge.instances_use(8193)
            bridge.safe_post(8193, 'data/ensure', {})
            self.assertIsNone(request.call_args.kwargs['params'])

    def test_background_copy_never_requests_gui_activation(self):
        with patch.object(bridge, 'safe_post', return_value={'success': True, 'result': {}}) as post:
            bridge.programs_copy('P:/image', 'analysis_copy', folder='/work')
        post.assert_called_once_with(8193, 'programs/copy', {
            'sourceProgramId': 'P:/image', 'name': 'analysis_copy', 'folder': '/work',
            'open': True, 'activate': False,
        })

    def test_registered_analysis_tool_uses_background_job_endpoint(self):
        tools = asyncio.run(bridge.mcp.list_tools())
        analysis = next(tool for tool in tools if tool.name == 'analysis_run')
        self.assertIn('background', analysis.inputSchema['properties'])
        with patch.object(bridge, 'safe_post', return_value={'success': True, 'result': {'isAnalyzing': True}}) as post:
            output = json.loads(bridge.analysis_run(background=True))
        post.assert_called_once_with(8193, 'analysis/run', {'background': 'true'})
        self.assertTrue(output['result']['isAnalyzing'])


if __name__ == '__main__':
    unittest.main()
