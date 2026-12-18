"""Windows recording playback. stdin holds one bounded Ogg followed by a live pipe."""
import ctypes as c
import os
import subprocess
import sys
import threading
import time
import tkinter as tk

u32, u16, ptr = c.c_uint32, c.c_uint16, c.c_void_p


class Format(c.Structure):
    _pack_ = 2
    _fields_ = [("tag", u16), ("channels", u16), ("rate", u32), ("speed", u32),
                ("align", u16), ("bits", u16), ("extra", u16)]


class Header(c.Structure):
    _fields_ = [("data", ptr), ("length", u32), ("recorded", u32), ("user", ptr),
                ("flags", u32), ("loops", u32), ("next", ptr), ("reserved", ptr)]


class Position(c.Structure):
    _fields_ = [("kind", u32), ("value", u32), ("other", u32)]


def check(status):
    if status:
        raise OSError("audio device refused operation")


def visible_parent():
    api = c.WinDLL("user32")
    parent = os.getppid()
    handles = []

    @c.WINFUNCTYPE(c.c_int, ptr, ptr)
    def visit(hwnd, _):
        pid = u32()
        api.GetWindowThreadProcessId(ptr(hwnd), c.byref(pid))
        if parent == pid.value and api.IsWindowVisible(ptr(hwnd)):
            title = c.create_unicode_buffer(128)
            api.GetWindowTextW(ptr(hwnd), title, len(title))
            if title.value == "Inkson":
                handles.append(ptr(hwnd))
        return 1

    for _ in range(300):
        api.EnumWindows(visit, None)
        if handles:
            return handles[0]
        time.sleep(.05)
    raise TimeoutError("missing Inkson main window")


def main():
    decoder = sys.argv[1]
    if not os.path.isabs(decoder):
        raise ValueError("absolute decoder required")
    length = int.from_bytes(sys.stdin.buffer.read(4), "little")
    if not 0 < length <= 2097152:
        raise ValueError("invalid recording size")
    ogg = sys.stdin.buffer.read(length)
    if len(ogg) != length or not ogg.startswith(b"OggS"):
        raise ValueError("invalid audio")
    stop = threading.Event()

    def watch():
        try:
            sys.stdin.buffer.read(1)
        finally:
            stop.set()

    threading.Thread(target=watch, daemon=True).start()
    # The decoder receives only this pipe. Bound duration even for malformed input.
    pcm = subprocess.run([decoder, "-nostdin", "-v", "error", "-protocol_whitelist", "pipe",
                          "-f", "ogg", "-i", "pipe:0", "-t", "30", "-f", "s16le",
                          "-ar", "48000", "-ac", "1", "pipe:1"], input=ogg,
                         stdout=subprocess.PIPE, check=True, timeout=10,
                         creationflags=subprocess.CREATE_NO_WINDOW).stdout
    del ogg
    if not pcm or len(pcm) % 2 or stop.is_set():
        return
    owner = None
    if sys.argv[2:] == ["--probe"]:
        owner = visible_parent()
        print("INKSON_MAIN_VISIBLE", os.getppid(), flush=True)
        # Keep the short reference tone in flight during the remote revocation round trip.
        pcm = (pcm * (1 + 1152000 // len(pcm)))[:1152000]
    root = tk.Tk()
    root.title("Inkson · 通话录音")
    root.geometry("380x156")
    root.configure(bg="#142137")
    root.protocol("WM_DELETE_WINDOW", stop.set)
    label = tk.Label(root, text="正在播放授权录音", bg="#142137", fg="white",
                     font=("Microsoft YaHei UI", 13))
    label.pack(pady=(24, 14))
    tk.Button(root, text="停止播放", command=stop.set, width=16).pack()
    root.update()
    if not root.winfo_viewable() or stop.is_set():
        root.destroy()
        return
    api = c.WinDLL("winmm")
    device = ptr()
    fmt = Format(1, 1, 48000, 96000, 2, 16, 0)
    buf = c.create_string_buffer(pcm)
    del pcm
    header = Header(c.addressof(buf), c.sizeof(buf) - 1)
    args = (device, c.byref(header), c.sizeof(header))
    check(api.waveOutOpen(c.byref(device), u32(-1), c.byref(fmt), 0, 0, 0))
    prepared = False
    notified = False
    revoked = False
    try:
        check(api.waveOutPrepareHeader(*args))
        prepared = True
        if stop.is_set():
            return
        check(api.waveOutWrite(*args))
        until = time.monotonic() + 32
        while not header.flags & 1:
            root.update()
            if stop.is_set():
                revoked = True
                break
            if time.monotonic() > until:
                raise TimeoutError()
            pos = Position(2)
            check(api.waveOutGetPosition(device, c.byref(pos), c.sizeof(pos)))
            if pos.value and not notified and not header.flags & 1:
                print("WINDOW_PLAYING", pos.value, flush=True)
                notified = True
            stop.wait(0.01)
    finally:
        check(api.waveOutReset(device))
        if prepared:
            check(api.waveOutUnprepareHeader(*args))
        check(api.waveOutClose(device))
        c.memset(buf, 0, c.sizeof(buf))
        root.destroy()
    if revoked and notified and header.flags & 1 and not header.flags & 16:
        if owner and visible_parent().value == owner.value:
            print("WINDOW_STOPPED_RESET_CLOSED", flush=True)
            c.WinDLL("user32").PostMessageW(owner, 0x0010, 0, 0)


if __name__ == "__main__":
    main()
