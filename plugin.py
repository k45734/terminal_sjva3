import os
from flask import Blueprint
from framework import get_logger


class P(object):
    package_name = __name__.split('.')[0]
    logger = get_logger(package_name)
    blueprint = Blueprint(
        package_name,
        package_name,
        url_prefix=f'/{package_name}',
        template_folder=os.path.join(os.path.dirname(__file__), 'templates'),
        static_folder=os.path.join(os.path.dirname(__file__), 'static'),
    )
    menu = {
        'title': package_name,
        'uri': package_name,
        'list': [],
    }
    plugin_info = {
        'version': '0.1.0',
        'name': package_name,
        'description': 'Web Terminal',
    }
    plugin_load = None
    plugin_unload = None


from .logic_terminal import LogicTerminal  # noqa: E402

P.plugin_unload = LogicTerminal.plugin_unload
