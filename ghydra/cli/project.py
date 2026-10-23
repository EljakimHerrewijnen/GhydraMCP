"""Project management commands."""

import json
from urllib.parse import quote

import click

from ..client.exceptions import GhidraError
from ..utils import should_page, page_output, rich_echo


@click.group('project')
def project():
    """Project management commands.

    Commands for managing Ghidra projects and files.
    """
    pass


@project.command('info')
@click.pass_context
def info(ctx):
    """Get information about the currently open Ghidra project.

    \b
    Example:
        ghydra project info
    """
    client = ctx.obj['client']
    formatter = ctx.obj['formatter']

    try:
        response = client.get('project')
        output = formatter.format_project_info(response)
        click.echo(output)

    except GhidraError as e:
        error_output = formatter.format_error(e)
        rich_echo(error_output, err=True)
        ctx.exit(1)


@project.command('list-files')
@click.option('--folder', default='/', help='Folder path (default: /)')
@click.option('--recursive/--no-recursive', default=True, help='Recursively list all files')
@click.option('--offset', type=int, default=0, help='Pagination offset')
@click.option('--limit', type=int, default=100, help='Maximum results to return')
@click.pass_context
def list_files(ctx, folder, recursive, offset, limit):
    """List files in the current Ghidra project.

    \b
    Examples:
        ghydra project list-files
        ghydra project list-files --folder "/malware"
        ghydra project list-files --no-recursive
    """
    client = ctx.obj['client']
    formatter = ctx.obj['formatter']
    config = ctx.obj['config']

    try:
        params = {
            'folder': folder,
            'recursive': str(recursive).lower(),
            'offset': offset,
            'limit': limit
        }

        response = client.get('project/files', params=params)
        output = formatter.format_simple_result(response)

        if should_page(config, ctx.obj['output_json']):
            page_output(output, use_pager=config.page_output)
        else:
            click.echo(output)

    except GhidraError as e:
        error_output = formatter.format_error(e)
        rich_echo(error_output, err=True)
        ctx.exit(1)


@project.command('open-file')
@click.option('--path', required=True, help='Path to file (e.g., "/malware.exe")')
@click.option('--activate', is_flag=True, help='Also select the program in the GUI')
@click.pass_context
def open_file(ctx, path, activate):
    """Silently load and select a program for API work in this instance.

    The GUI tab stays unchanged unless --activate is supplied.

    \b
    Example:
        ghydra project open-file --path "/malware.exe"
    """
    client = ctx.obj['client']
    formatter = ctx.obj['formatter']

    try:
        data = {'path': path, 'activate': activate}

        response = client.post('project/open', json_data=data)
        output = formatter.format_simple_result(response)
        click.echo(output)

    except GhidraError as e:
        error_output = formatter.format_error(e)
        rich_echo(error_output, err=True)
        ctx.exit(1)


@project.command('select-program')
@click.option('--program-id', required=True, help='Project:/path ID, or current to follow the GUI')
@click.pass_context
def select_program(ctx, program_id):
    """Select an open API program without changing the GUI tab."""
    try:
        response = ctx.obj['client'].post('program', json_data={'programId': program_id})
        click.echo(ctx.obj['formatter'].format_simple_result(response))
    except GhidraError as e:
        rich_echo(ctx.obj['formatter'].format_error(e), err=True)
        ctx.exit(1)


@project.command('copy-program')
@click.option('--source-program-id', required=True, help='Source Project:/path ID (saved state)')
@click.option('--name', required=True, help='New program name')
@click.option('--folder', default='/', help='Destination project folder')
@click.pass_context
def copy_program(ctx, source_program_id, name, folder):
    """Copy a saved program and select the copy for background API work."""
    try:
        response = ctx.obj['client'].post('programs/copy', json_data={
            'sourceProgramId': source_program_id, 'name': name, 'folder': folder,
            'open': True, 'activate': False,
        })
        click.echo(json.dumps(response if ctx.obj['output_json'] else response['result'], indent=2))
    except GhidraError as e:
        rich_echo(ctx.obj['formatter'].format_error(e), err=True)
        ctx.exit(1)


@project.command('save')
@click.option('--program-id', default='current', help='Project:/path ID (default: API working program)')
@click.pass_context
def save_program(ctx, program_id):
    """Save an open program to its existing project file without dialogs."""
    endpoint = 'program/save' if program_id == 'current' else f'programs/{quote(program_id, safe="")}/save'
    _save(ctx, endpoint)


@project.command('saveall')
@click.pass_context
def save_all_programs(ctx):
    """Save all open programs in this instance, including background programs."""
    _save(ctx, 'programs/saveall')


def _save(ctx, endpoint):
    try:
        response = ctx.obj['client'].post(endpoint, json_data={})
        # Keep counts and per-program outcomes visible in text and JSON modes.
        click.echo(json.dumps(response if ctx.obj['output_json'] else response['result'], indent=2))
    except GhidraError as e:
        if getattr(e, 'response_data', None):
            click.echo(json.dumps(e.response_data, indent=2))
        else:
            rich_echo(ctx.obj['formatter'].format_error(e), err=True)
        ctx.exit(1)
