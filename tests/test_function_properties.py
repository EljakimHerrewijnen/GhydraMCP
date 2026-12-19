"""Offline contracts for function-property MCP tools and their visible results."""
import asyncio
import json
import unittest
from unittest.mock import patch

import bridge_mcp_hydra as bridge


class FunctionPropertiesTests(unittest.TestCase):
    def test_tool_schema_exposes_optional_flags(self):
        tools = {tool.name: tool for tool in asyncio.run(bridge.mcp.list_tools())}
        properties = tools['functions_set_properties'].inputSchema['properties']
        for key in ('address', 'name', 'external_entry_point', 'variadic', 'calling_convention', 'port'):
            self.assertIn(key, properties)

    def test_false_flags_are_sent_and_response_preserves_properties(self):
        result = {'success': True, 'result': {'externalEntryPoint': False, 'variadic': False}}
        with patch.object(bridge, '_get_instance_port', return_value=8194), \
                patch.object(bridge, 'safe_patch', return_value=result) as request:
            actual = bridge.functions_set_properties(address='1000', external_entry_point=False, variadic=False)
        request.assert_called_once_with(8194, 'functions/1000/properties',
                                        {'external_entry_point': False, 'variadic': False})
        self.assertEqual(json.loads(actual)['result'], result['result'])

    def test_name_encoding_and_omitted_flags(self):
        with patch.object(bridge, '_get_instance_port', return_value=8195), \
                patch.object(bridge, 'safe_patch', return_value={'success': True}) as request:
            bridge.functions_set_properties(name='name + / item', calling_convention='default')
        request.assert_called_once_with(8195, 'functions/by-name/name%20%2B%20%2F%20item/properties',
                                        {'calling_convention': 'default'})

    def test_invalid_requests_never_contact_ghidra(self):
        with patch.object(bridge, '_get_instance_port', side_effect=AssertionError('unexpected connection')):
            for kwargs in ({}, {'address': '1000'}, {'variadic': True},
                           {'name': 'fn', 'address': '1000', 'variadic': True},
                           {'address': '1000', 'variadic': 'false'}):
                with self.subTest(kwargs=kwargs):
                    self.assertTrue(bridge.functions_set_properties(**kwargs).startswith('Error:'))

    def test_function_info_displays_actual_flags(self):
        text = bridge.format_function_info({'success': True, 'result': {
            'name': 'fn', 'address': '1000', 'signature': 'void fn(...)',
            'externalEntryPoint': True, 'variadic': True, 'callingConvention': '__stdcall'}})
        self.assertIn('External entry: true', text)
        self.assertIn('Variadic: true', text)
        self.assertIn('Calling convention: __stdcall', text)


if __name__ == '__main__':
    unittest.main()
