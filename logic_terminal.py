import base64
import codecs
import fcntl
import os
import platform
import pty
import selectors
import signal
import struct
import subprocess
import termios
import threading
import time
import traceback

from .setup import *

name = 'terminal'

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
        upper_k = k.upper()
        if any(word in upper_k for word in SENSITIVE_ENV_KEYWORDS):
            continue
        env[k] = v
    env.setdefault('TERM', 'xterm-256color')
    return env


def _is_authorized_admin():
    # SJVA3 사용자 모델 필드에 맞게 필요 시 조정
    if not getattr(current_user, 'is_authenticated', False):
        return False
    user_type = getattr(current_user, 'user_type', None)
    if user_type is not None and user_type not in ('admin', 0):
        return False
    if hasattr(current_user, 'is_admin') and not current_user.is_admin:
        return False
    return True


class ModuleTerminal(PluginModuleBase):
    pty_list = {}
    sid_list = []
    lock = threading.Lock()

    def __init__(self, P):
        super(ModuleTerminal, self).__init__(P, name='terminal')
        self.route()

    def process_menu(self, page, req):
        if not _is_authorized_admin():
            return 'Forbidden', 403
        arg = {'package_name': P.package_name}
        return render_template(f'{P.package_name}_{name}.html', arg=arg)

    def route(self):
        @F.socketio.on('connect', namespace=f'/{P.package_name}')
        def connect():
            sid = request.sid
            try:
                if not _is_authorized_admin():
                    P.logger.warning(
                        '터미널 연결 거부(권한 없음) - SID: %s, IP: %s',
                        sid,
                        request.remote_addr,
                    )
                    return False

                if os.name != 'posix' or platform.system() == 'Windows':
                    P.logger.warning('PTY 터미널은 POSIX 환경만 지원합니다.')
                    return False

                with ModuleTerminal.lock:
                    if len(ModuleTerminal.pty_list) >= MAX_SESSIONS:
                        P.logger.warning(
                            '터미널 연결 거부(세션 한도 초과) - SID: %s', sid
                        )
                        return False

                cmd = os.environ.get('SHELL') or '/bin/bash'
                master, slave = pty.openpty()
                popen = subprocess.Popen(
                    [cmd],
                    stdin=slave,
                    stdout=slave,
                    stderr=slave,
                    env=_build_safe_env(),
                    start_new_session=True,
                    close_fds=True,
                )

                P.logger.info(
                    '터미널 연결 시작 - PID: %s, SID: %s, IP: %s',
                    popen.pid,
                    sid,
                    request.remote_addr,
                )

                with ModuleTerminal.lock:
                    ModuleTerminal.pty_list[sid] = {
                        'popen': popen,
                        'master': master,
                        'slave': slave,
                        'last_active': time.monotonic(),
                        'closed': False,
                    }
                    ModuleTerminal.sid_list.append(sid)

                F.socketio.start_background_task(self.output_emit, sid)
                return True
            except Exception as e:
                P.logger.error('Connect Exception: %s', e)
                P.logger.debug(traceback.format_exc())
                self._close_terminal(sid)
                return False

        @F.socketio.on('disconnect', namespace=f'/{P.package_name}')
        def disconnect():
            self._close_terminal(request.sid)

        @F.socketio.on('input', namespace=f'/{P.package_name}')
        def input_command(data):
            try:
                if not _is_authorized_admin():
                    return
                sid = request.sid
                with ModuleTerminal.lock:
                    entry = ModuleTerminal.pty_list.get(sid)
                    if not entry or entry.get('closed'):
                        return
                    fd = entry['master']
                    entry['last_active'] = time.monotonic()

                payload = data.get('data') if isinstance(data, dict) else data
                if not isinstance(payload, (str, bytes)):
                    return
                raw = base64.b64decode(payload, validate=True)
                if not raw or len(raw) > MAX_INPUT_BYTES:
                    return
                os.write(fd, raw)
            except Exception as e:
                P.logger.error('Input Exception: %s', e)
                P.logger.debug(traceback.format_exc())

        @F.socketio.on('resize', namespace=f'/{P.package_name}')
        def resize_terminal(data):
            try:
                if not _is_authorized_admin() or not isinstance(data, dict):
                    return
                sid = request.sid
                rows = int(data.get('rows', 0))
                cols = int(data.get('cols', 0))
                if not (1 <= rows <= 300 and 1 <= cols <= 500):
                    return
                with ModuleTerminal.lock:
                    entry = ModuleTerminal.pty_list.get(sid)
                    if not entry or entry.get('closed'):
                        return
                    fd = entry['master']
                self.set_winsize(fd, rows, cols)
            except Exception as e:
                P.logger.error('Resize Exception: %s', e)
                P.logger.debug(traceback.format_exc())

    def _close_terminal(self, sid):
        with ModuleTerminal.lock:
            entry = ModuleTerminal.pty_list.pop(sid, None)
            if sid in ModuleTerminal.sid_list:
                ModuleTerminal.sid_list.remove(sid)
        if not entry:
            return

        entry['closed'] = True
        popen = entry.get('popen')
        if popen is not None and popen.poll() is None:
            try:
                os.killpg(os.getpgid(popen.pid), signal.SIGTERM)
                popen.wait(timeout=2)
            except Exception:
                try:
                    os.killpg(os.getpgid(popen.pid), signal.SIGKILL)
                    popen.wait(timeout=2)
                except Exception:
                    pass

        for key in ('master', 'slave'):
            fd = entry.get(key)
            if fd is not None and fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
        P.logger.info('터미널 세션 정리 완료: %s', sid)

    def output_emit(self, sid):
        with ModuleTerminal.lock:
            session = ModuleTerminal.pty_list.get(sid)
            if not session:
                return
            fd = session['master']
            popen = session['popen']

        decoder = codecs.getincrementaldecoder('utf-8')(errors='replace')
        sel = selectors.DefaultSelector()
        sel.register(fd, selectors.EVENT_READ)
        try:
            max_read_bytes = 1024 * 20
            while True:
                F.socketio.sleep(0.02)
                with ModuleTerminal.lock:
                    cur = ModuleTerminal.pty_list.get(sid)
                    if not cur or cur.get('closed'):
                        break
                    idle = time.monotonic() - cur.get('last_active', 0)

                if idle > IDLE_TIMEOUT_SEC:
                    P.logger.info('유휴 시간 초과로 터미널 종료 - SID: %s', sid)
                    break
                if popen.poll() is not None:
                    P.logger.debug('셸 프로세스 종료 감지 (PID: %s)', popen.pid)
                    break

                events = sel.select(timeout=0)
                if events:
                    try:
                        payload = os.read(fd, max_read_bytes)
                        if not payload:
                            break
                        output = decoder.decode(payload, final=False)
                        if output:
                            F.socketio.emit(
                                'output',
                                output,
                                namespace=f'/{P.package_name}',
                                room=sid,
                            )
                    except (OSError, IOError):
                        break

            tail = decoder.decode(b'', final=True)
            if tail:
                F.socketio.emit(
                    'output',
                    tail,
                    namespace=f'/{P.package_name}',
                    room=sid,
                )
        except Exception as e:
            P.logger.error('Output Emit Exception: %s', e)
            P.logger.debug(traceback.format_exc())
        finally:
            try:
                sel.unregister(fd)
            except Exception:
                pass
            sel.close()
            self._close_terminal(sid)

    def set_winsize(self, fd, row, col, xpix=0, ypix=0):
        try:
            winsize = struct.pack('HHHH', row, col, xpix, ypix)
            fcntl.ioctl(fd, termios.TIOCSWINSZ, winsize)
        except Exception as e:
            P.logger.error('Set Winsize Error: %s', e)

    def plugin_unload(self):
        with ModuleTerminal.lock:
            sids = list(ModuleTerminal.pty_list.keys())
        for sid in sids:
            self._close_terminal(sid)

    def wait_input(self, command):
        def func(cmd_text):
            if not isinstance(cmd_text, str) or not cmd_text:
                return
            with ModuleTerminal.lock:
                current_count = len(ModuleTerminal.sid_list)
            while True:
                with ModuleTerminal.lock:
                    if len(ModuleTerminal.sid_list) != current_count:
                        if not ModuleTerminal.sid_list:
                            return
                        target_sid = ModuleTerminal.sid_list[-1]
                        entry = ModuleTerminal.pty_list.get(target_sid)
                        if not entry or entry.get('closed'):
                            return
                        fd = entry['master']
                        entry['last_active'] = time.monotonic()
                        break
                time.sleep(0.1)
            os.write(fd, (cmd_text + '\n').encode('utf-8'))

        t = threading.Thread(target=func, args=(command,))
        t.daemon = True
        t.start()
