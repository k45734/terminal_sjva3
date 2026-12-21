# -*- coding: utf-8 -*-
import base64
import codecs
import fcntl
import os
import platform
import pty
import select
import signal
import struct
import subprocess
import termios
import threading
import time
import traceback

from flask import request
from flask_login import current_user

from framework import socketio
from .plugin import logger, package_name

MAX_SESSIONS = 3
MAX_INPUT_BYTES = 4096
IDLE_TIMEOUT_SEC = 1800
SENSITIVE_ENV_KEYWORDS = (
    'SECRET',
    'TOKEN',
    'PASSWORD',
    'PASSWD',
    'API_KEY',
    'AUTH',
    'PRIVATE',
)


def _build_safe_env():
    env = {}
    for k, v in os.environ.items():
        upper_k = str(k).upper()
        if any(word in upper_k for word in SENSITIVE_ENV_KEYWORDS):
            continue
        env[k] = v
    env.setdefault('TERM', 'xterm-256color')
    return env


def _is_authorized_admin():
    if not getattr(current_user, 'is_authenticated', False):
        return False
    user_type = getattr(current_user, 'user_type', None)
    if user_type is not None and user_type not in ('admin', 0):
        return False
    if hasattr(current_user, 'is_admin') and not current_user.is_admin:
        return False
    return True


def _wait_process_exit(popen, timeout=2.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if popen.poll() is not None:
            return True
        time.sleep(0.05)
    return popen.poll() is not None


class LogicTerminal(object):
    pty_list = {}
    sid_list = []
    lock = threading.Lock()
    _handlers_registered = False

    @classmethod
    def register_socketio(cls):
        if cls._handlers_registered:
            return
        ns = '/%s' % package_name

        @socketio.on('connect', namespace=ns)
        def on_connect():
            sid = request.sid
            try:
                # 1단계 진단용: 실제 SJVA3/SJVA2 사용자 모델 확인 후 _is_authorized_admin()으로 복구
                if not getattr(current_user, 'is_authenticated', False):
                    logger.warning(
                        'terminal connect denied (unauthenticated) - sid:%s, ip:%s',
                        sid,
                        request.remote_addr,
                    )
                    return False

                if os.name != 'posix' or platform.system() == 'Windows':
                    logger.warning('PTY terminal requires POSIX.')
                    return False

                with cls.lock:
                    if len(cls.pty_list) >= MAX_SESSIONS:
                        logger.warning('terminal connect denied (max sessions) - sid:%s', sid)
                        return False

                cmd = os.environ.get('SHELL') or '/bin/bash'
                master, slave = pty.openpty()
                popen = subprocess.Popen(
                    [cmd],
                    stdin=slave,
                    stdout=slave,
                    stderr=slave,
                    env=_build_safe_env(),
                    preexec_fn=os.setsid,
                    close_fds=True,
                )

                with cls.lock:
                    cls.pty_list[sid] = {
                        'popen': popen,
                        'master': master,
                        'slave': slave,
                        'last_active': time.time(),
                        'closed': False,
                    }
                    cls.sid_list.append(sid)

                logger.info('terminal start - pid:%s, sid:%s, ip:%s', popen.pid, sid, request.remote_addr)
                socketio.start_background_task(cls.output_emit, sid)
                return True
            except Exception as e:
                logger.error('connect exception:%s', e)
                logger.error(traceback.format_exc())
                cls._close_terminal(sid)
                return False

        @socketio.on('disconnect', namespace=ns)
        def on_disconnect():
            cls._close_terminal(request.sid)

        @socketio.on('input', namespace=ns)
        def on_input(data):
            try:
                if not getattr(current_user, 'is_authenticated', False):
                    return
                sid = request.sid
                with cls.lock:
                    entry = cls.pty_list.get(sid)
                    if not entry or entry.get('closed'):
                        return
                    fd = entry['master']
                    entry['last_active'] = time.time()

                payload = data.get('data') if isinstance(data, dict) else data
                if isinstance(payload, bytes):
                    payload = payload.decode('ascii', errors='ignore')
                if not isinstance(payload, str):
                    return

                clean_b64 = ''.join(payload.split())
                missing_pad = (-len(clean_b64)) % 4
                if missing_pad:
                    clean_b64 += '=' * missing_pad
                raw = base64.b64decode(clean_b64)

                if not raw or len(raw) > MAX_INPUT_BYTES:
                    return
                os.write(fd, raw)
            except Exception as e:
                logger.error('input exception:%s', e)
                logger.error(traceback.format_exc())

        @socketio.on('resize', namespace=ns)
        def on_resize(data):
            try:
                if not getattr(current_user, 'is_authenticated', False) or not isinstance(data, dict):
                    return
                sid = request.sid
                rows = int(data.get('rows', 0))
                cols = int(data.get('cols', 0))
                if not (1 <= rows <= 300 and 1 <= cols <= 500):
                    return
                with cls.lock:
                    entry = cls.pty_list.get(sid)
                    if not entry or entry.get('closed'):
                        return
                    fd = entry['master']
                cls.set_winsize(fd, rows, cols)
            except Exception as e:
                logger.error('resize exception:%s', e)
                logger.error(traceback.format_exc())

        cls._handlers_registered = True

    @classmethod
    def _close_terminal(cls, sid):
        with cls.lock:
            entry = cls.pty_list.pop(sid, None)
            if sid in cls.sid_list:
                cls.sid_list.remove(sid)
        if not entry:
            return

        entry['closed'] = True
        popen = entry.get('popen')
        if popen is not None and popen.poll() is None:
            try:
                os.killpg(os.getpgid(popen.pid), signal.SIGTERM)
                if not _wait_process_exit(popen, timeout=2.0):
                    os.killpg(os.getpgid(popen.pid), signal.SIGKILL)
                    _wait_process_exit(popen, timeout=2.0)
            except Exception:
                try:
                    popen.kill()
                except Exception:
                    pass

        for key in ('master', 'slave'):
            fd = entry.get(key)
            if fd is not None and fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
        logger.info('terminal session closed: %s', sid)

    @classmethod
    def output_emit(cls, sid):
        with cls.lock:
            session = cls.pty_list.get(sid)
            if not session:
                return
            fd = session['master']
            popen = session['popen']

        decoder = codecs.getincrementaldecoder('utf-8')(errors='replace')
        ns = '/%s' % package_name
        max_read_bytes = 1024 * 20
        try:
            while True:
                socketio.sleep(0.02)
                with cls.lock:
                    cur = cls.pty_list.get(sid)
                    if not cur or cur.get('closed'):
                        break
                    idle = time.time() - cur.get('last_active', 0)

                if idle > IDLE_TIMEOUT_SEC:
                    logger.info('terminal idle timeout - sid:%s', sid)
                    break
                if popen.poll() is not None:
                    break

                readable, _, _ = select.select([fd], [], [], 0)
                if readable:
                    try:
                        payload = os.read(fd, max_read_bytes)
                        if not payload:
                            break
                        text = decoder.decode(payload, final=False)
                        if text:
                            socketio.emit('output', text, namespace=ns, room=sid)
                    except (OSError, IOError):
                        break

            tail = decoder.decode('', final=True)
            if tail:
                socketio.emit('output', tail, namespace=ns, room=sid)
        except Exception as e:
            logger.error('output_emit exception:%s', e)
            logger.error(traceback.format_exc())
        finally:
            cls._close_terminal(sid)

    @staticmethod
    def set_winsize(fd, row, col, xpix=0, ypix=0):
        try:
            winsize = struct.pack('HHHH', row, col, xpix, ypix)
            fcntl.ioctl(fd, termios.TIOCSWINSZ, winsize)
        except Exception as e:
            logger.error('set_winsize error:%s', e)

    @classmethod
    def plugin_load(cls):
        cls.register_socketio()

    @classmethod
    def plugin_unload(cls):
        with cls.lock:
            sids = list(cls.pty_list.keys())
        for sid in sids:
            cls._close_terminal(sid)
