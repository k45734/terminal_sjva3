# -*- coding: utf-8 -*-
import os
import traceback

from flask import Blueprint, render_template
from flask_login import current_user, login_required

from framework import socketio
from framework.logger import get_logger

package_name = __name__.split('.')[0]
logger = get_logger(package_name)

blueprint = Blueprint(
    package_name,
    package_name,
    url_prefix='/%s' % package_name,
    template_folder=os.path.join(os.path.dirname(__file__), 'templates'),
)

menu = {
    'main': [package_name, u'터미널'],
    'sub': [
        ['terminal', u'웹 터미널'],
    ],
    'category': 'system',
}

plugin_info = {
    'version': '0.1.0',
    'name': u'터미널',
    'category_name': 'system',
    'icon': '',
    'developer': 'local',
    'description': u'SJVA2 웹 터미널 플러그인',
    'home': '',
    'more': '',
}

from .logic_terminal import LogicTerminal  # noqa: E402


def plugin_load():
    LogicTerminal.plugin_load()


def plugin_unload():
    LogicTerminal.plugin_unload()


@blueprint.route('/')
@login_required
def home():
    arg = {'package_name': package_name}
    return render_template('%s_terminal.html' % package_name, arg=arg)


@blueprint.route('/<sub>')
@login_required
def first_menu(sub):
    try:
        if sub == 'terminal':
            arg = {'package_name': package_name}
            return render_template('%s_terminal.html' % package_name, arg=arg)
        return render_template('sample.html', title='%s - %s' % (package_name, sub))
    except Exception as e:
        logger.error('Exception:%s', e)
        logger.error(traceback.format_exc())
