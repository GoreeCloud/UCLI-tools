"""Bounded, deadline-driven local helper exchange on Linux.

No shell, no stderr retention, no unbounded communicate() buffer. On
failure the private child process group is terminated. A failed mutation
may already have taken effect, so callers must read back before retry.
"""
import os
import selectors
import signal
import subprocess
import time

MAX_RESPONSE=256*1024
MAX_REQUEST=2*1024*1024
TIMEOUT=180

def exchange(command,request,*,timeout=TIMEOUT,limit=MAX_RESPONSE):
    if len(request)>MAX_REQUEST:
        raise ValueError("helper request too large")
    deadline=time.monotonic()+timeout
    data=bytearray()
    child=subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL,start_new_session=True)
    success=False
    try:
        with selectors.DefaultSelector() as sel:
            for stream in (child.stdin,child.stdout):
                os.set_blocking(stream.fileno(),False)
            sel.register(child.stdout,selectors.EVENT_READ)
            if request:
                sel.register(child.stdin,selectors.EVENT_WRITE)
            else:
                child.stdin.close()
            offset=0
            while sel.get_map():
                remaining=deadline-time.monotonic()
                if remaining<=0:
                    raise subprocess.TimeoutExpired(command,timeout)
                events=sel.select(remaining)
                for key,event in events:
                    stream=key.fileobj
                    if event==selectors.EVENT_WRITE:
                        try:
                            offset+=os.write(stream.fileno(),request[offset:offset+16384])
                        except BlockingIOError:
                            continue
                        if offset==len(request):
                            sel.unregister(stream)
                            stream.close()
                    else:
                        try:
                            chunk=os.read(stream.fileno(),min(16384,limit+1-len(data)))
                        except BlockingIOError:
                            continue
                        if not chunk:
                            sel.unregister(stream)
                            stream.close()
                        else:
                            data.extend(chunk)
                            if len(data)>limit:
                                raise ValueError("helper response exceeds limit")
            remaining=deadline-time.monotonic()
            if remaining<=0:
                raise subprocess.TimeoutExpired(command,timeout)
            decoded=data.decode("utf-8",errors="strict")
            rc=child.wait(timeout=remaining)
            if rc:
                raise subprocess.CalledProcessError(rc,command)
            success=True
            return decoded
    finally:
        if not success:
            # The private session contains only this helper and descendants.
            # Also kill descendants retaining the pipe after leader exit.
            try:
                os.killpg(child.pid,signal.SIGKILL)
            except ProcessLookupError:
                pass
        for stream in (child.stdin,child.stdout):
            stream.close()
        if not success:
            child.wait(timeout=5)
