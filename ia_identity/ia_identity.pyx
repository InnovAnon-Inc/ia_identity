#! /usr/bin/env python
# cython: language_level=3
# distutils: language=c++

import ast
from contextlib  import ExitStack, contextmanager
from dataclasses import dataclass
import dis
import hashlib
import importlib
import inspect
from io          import StringIO
import logging
import multiprocessing
import os
from pathlib     import Path
import platform
import re
import shlex
import shutil
import socket
import subprocess
from subprocess  import Popen
import sys
import sysconfig
import time
import tomllib
from types       import *
from typing      import *

import lib_programname
import setproctitle

def get_pid(pid:int|None=None)->int:
    return pid if pid is not None else os.getpid() # TODO use or ?

def get_hostname(hostname:str|None=None)->str:
    return hostname or socket.gethostname().split('.')[0]

def get_version(version:str|None=None) -> str|None:
    if version:
        return version
    try:
        from . import version # FIXME yeah that needs to go into a module dir
        return str(version.version)
    except (ImportError, AttributeError) as e:
        logging.error(f'no version: {e}')
        return None

# TODO dedup name gen logic

def get_simple_name(
        pid        :int      |None=None,
        hostname   :str      |None=None,
        version    :str      |None=None,
        cf         :FrameType|None=None,
        salt       :str           ="",
        limit      :int           =12,)->str:
    _pid    :int            = get_pid(pid)
    hostname:str            = get_hostname(hostname)
    version :str      |None = get_version(version)
    cf      :FrameType|None = cf or inspect.currentframe()
    src_hash:str      |None = get_source_frame_checksum     (cf=cf,                   salt=salt, limit=limit)
    dis_hash:str      |None = get_disassembly_frame_checksum(cf=cf,                   salt=salt, limit=limit)
    # TODO execution mode
    segments:List[str|None] = [hostname, str(_pid), __package__, version, __name__, src_hash, dis_hash,]
    segments                = list(filter(None, segments))
    return '.'.join(segments)

def get_sha256_checksum(content: str, salt: str = "", limit:int=12) -> str:
    identity_string:str   = f'{content}:{salt}'
    identity_bytes :bytes = identity_string.encode()
    identity_digest:str   = hashlib.sha256(identity_bytes).hexdigest()
    return identity_digest[:limit]

def get_source_checksum(source_code: str, salt: str = "", limit:int=12) -> str:
    tree      :ast.AST = ast.parse(source_code)
    clean_code:str     = ast.dump(tree)
    return get_sha256_checksum(content=clean_code, salt=salt, limit=limit)

def get_source_file_checksum(source_path:Path|None=None, salt:str="", limit:int=12)->str|None:
    import lib_programname
    source_path:Path  = source_path or lib_programname.get_path_executed_script()
    #source_code:str  = source_path.read_text()
    #return get_source_checksum(source_code=source_code, salt=salt, limit=limit)
    raw_data         :bytes = source_path.read_bytes()
    identity_bytes   :bytes = raw_data + salt.encode()
    identity_digest  :str   = hashlib.sha256(identity_bytes).hexdigest()
    return identity_digest[:limit]

def get_source_module(cf:FrameType|None=None)->ModuleType|None:
    cf: FrameType|None = cf or inspect.currentframe()
    if (cf is None): return None
    return inspect.getmodule(cf)

def get_source_module_checksum(cm:ModuleType|None=None, salt:str="", limit:int=12)->str|None:
    if (cm is None): return None
    try:
        source_code:str  = inspect.getsource(cm)
    except (OSError,TypeError,SyntaxError,) as error:
        logging.error(error)
        return None
    return get_source_checksum(source_code=source_code, salt=salt, limit=limit)

def get_source_frame_checksum(cf:FrameType|None=None, salt:str="", limit:int=12)->str|None:
    cm:ModuleType|None = get_source_module(cf=cf)
    return get_source_module_checksum(cm=cm, salt=salt, limit=limit)

def disassemble_module(module:ModuleType)->str:
    result: StringIO = StringIO()
    dis.dis(module, file=result) # TODO ModuleType to (MethodType | FunctionType | CodeType | type | Callable[..., Any] | str | bytes | bytearray | None)
    return result.getvalue()

def get_disassembly_module_checksum(cm: ModuleType|None, salt:str="", limit:int=12) -> str|None:
    if (cm is None): return None
    raw_code  :str = disassemble_module(cm)
    clean_code:str = re.sub(r'at 0x[0-9a-fA-F]+', '', raw_code) # strip addresses
    return get_sha256_checksum(content=clean_code, salt=salt, limit=limit)

def get_disassembly_frame_checksum(cf:FrameType|None=None, salt:str="", limit:int=12)->str|None:
    cm:ModuleType|None = get_source_module(cf=cf)
    return get_disassembly_module_checksum(cm=cm, salt=salt, limit=limit)

def get_sophisticated_name(
        pid        :int      |None=None,
        hostname   :str      |None=None,
        version    :str      |None=None,
        source_path:Path     |None=None,
        cf         :FrameType|None=None,
        salt       :str           ="",
        limit      :int           =12,)->str:
    _pid    :int            = get_pid     (pid)
    hostname:str            = get_hostname(hostname)
    version :str      |None = get_version (version)
    #with bootstrapped(dependencies={ 'lib_programname' : 'lib_programname', }): # in host venv
    fil_hash:str      |None = get_source_file_checksum      (source_path=source_path, salt=salt, limit=limit)
    cf      :FrameType|None = cf or inspect.currentframe()
    src_hash:str      |None = get_source_frame_checksum     (cf=cf,                   salt=salt, limit=limit)
    src_hash                = src_hash if src_hash != fil_hash else None
    dis_hash:str      |None = get_disassembly_frame_checksum(cf=cf,                   salt=salt, limit=limit)
    # TODO execution mode
    segments:List[str|None] = [hostname, str(_pid), __package__, version, __name__, fil_hash, src_hash, dis_hash, ]
    segments                = list(filter(None, segments))
    return '.'.join(segments)

def get_unused_port() -> int: # TODO optional preference port
    """Ask the OS for a free port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]






