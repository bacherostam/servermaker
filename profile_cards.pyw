# Windows personal profile viewer. Only DPAPI-protected data may be embedded here.
import base64
import ctypes
from ctypes import wintypes
import json
import sys
import urllib.parse
import ipaddress

DATA="__CARDS__"
LABELS = {
    "4": ("Direct", "اتصال مستقیم به آلمان با گواهی دامنه", "#7ee3ca"),
    "2": ("Direct IP", "اتصال مستقیم به آلمان با گواهی IP", "#8ccaff"),
    "8": ("Relay WARP", "ورودی ایران، خروجی خارجی از WARP", "#cdb7ff"),
    "6": ("Relay", "ورودی ایران، خروجی خارجی از آلمان", "#ffcb88"),
}


class Blob(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("ptr", ctypes.c_void_p)]


def protect(data, encrypt=False):
    buf = ctypes.create_string_buffer(data)
    plain = Blob(len(data), ctypes.cast(buf, ctypes.c_void_p))
    output = Blob()
    func = ctypes.windll.crypt32.CryptProtectData if encrypt else ctypes.windll.crypt32.CryptUnprotectData
    func.restype = wintypes.BOOL
    if not func(ctypes.byref(plain), None, None, None, None, 1, ctypes.byref(output)):
        raise OSError("Windows identity mismatch")
    try:
        return ctypes.string_at(output.ptr, output.size)
    finally:
        ctypes.windll.kernel32.LocalFree(ctypes.c_void_p(output.ptr))


def main():
    import tkinter as tk
    from tkinter import messagebox
    ctypes.windll.user32.SetProcessDPIAware()
    w = tk.Tk()
    w.withdraw()
    try:
        cards = json.loads(protect(base64.b64decode(DATA)))
        if set(cards) not in (set(LABELS), {"4"}):
            raise ValueError()
        direct_host = urllib.parse.urlsplit(cards["4"]["value"]).hostname
        try:
            ipaddress.ip_address(direct_host)
            direct_label = "اتصال با IP آلمان و اعتبارسنجی دامنه"
        except ValueError:
            direct_label = "Direct    •    " + direct_host
    except Exception:
        messagebox.showerror("SERMAKE", "این پرونده فقط با حساب ویندوزی سازنده باز می‌شود.")
        return
    bg, dark, fg = "#10233a", "#213955", "#edf5ff"
    single = len(cards) == 1
    w.title("SERMAKE  |  Direct" if single else "SERMAKE  |  Profiles")
    w.configure(bg=bg)
    w.resizable(False, False)
    def line(s, color=fg, sz=15, bold=False):
        f = ("Segoe UI", -sz, "bold" if bold else "normal")
        label = tk.Label(w, text=s, font=f, fg=color, bg=bg)
        label.pack(padx=16, pady=3)
        return label
    line("SERMAKE     /     DIRECT" if single else "SERMAKE     /     PROFILES", fg, 19, True)
    bar = tk.Frame(w, bg=bg)
    bar.pack(padx=12, pady=6)
    note = line("", fg, 16, True)
    body = tk.Frame(w, bg=bg)
    body.pack(padx=14, pady=3)
    img = tk.Label(body, bg="white", bd=0, highlightthickness=0)
    photos = {k: tk.PhotoImage(data=cards[k]["image"], format="png") for k in cards}
    tests = tk.Label(body, bg=dark, fg=fg, justify="center", font=("Segoe UI", -16),
                     text="۱   Direct IP\n۳   Direct Domain\n۵   Relay\n۷   Relay WARP\n\n"
                          "این چهار مسیر بدون TLS فقط در آزمایش موقت در دسترس‌اند.\n"
                          "در حال حاضر هیچ‌کدام فعال نیست.\n\nSERMAKE   /   route_lab_windows.py")
    foot = line("", "#c1d9e8", 14)
    line("خصوصی است. عکس یا لینک این QR را برای دیگران نفرستید.", "#ffd08b", 14)
    tabs = {}
    def select(k):
        for key, btn in tabs.items():
            color = LABELS[key][2] if key in LABELS else "#cdd6e2"
            btn.configure(bg=color if key == k else dark, fg=bg if key == k else fg)
        img.pack_forget()
        tests.pack_forget()
        if k == "test":
            note.configure(text="مسیرهای آزمایش", fg=fg)
            tests.pack(ipadx=18, ipady=36)
            foot.configure(text="آزمایش در بخش جداگانه با شناسه‌های موقت انجام می‌شود.")
        else:
            title, desc, accent = LABELS[k]
            note.configure(text=direct_label if k == "4" else desc, fg=accent)
            img.configure(image=photos[k])
            img.pack()
            foot.configure(text="Scan QR   •   SERMAKE " + title + "   •   TLS on   •   Mux off")
    for pos, k in enumerate([] if single else [*LABELS, "test"]):
        text = LABELS[k][0] if k in LABELS else "آزمایش"
        b = tk.Button(bar, text=text, padx=11, pady=6, relief="flat", bd=0,
                      font=("Segoe UI", -14, "bold"), command=lambda key=k: select(key))
        b.pack(side="left", padx=3)
        tabs[k] = b
        if k in LABELS:
            w.bind(k, lambda event, key=k: select(key))
    tk.Button(w, text="بستن", command=w.destroy, font=("Segoe UI", -14), width=12,
              relief="flat").pack(pady=(4, 10))
    select(sys.argv[1] if len(sys.argv) > 1 and sys.argv[1] in tabs else "4")
    w.bind("<Escape>", lambda event: w.destroy())
    w.update_idletasks()
    left = max(0, (w.winfo_screenwidth() - w.winfo_reqwidth()) // 2)
    top = max(0, (w.winfo_screenheight() - w.winfo_reqheight() - 48) // 2)
    w.geometry("+" + str(left) + "+" + str(top))
    w.deiconify()
    w.lift()
    w.attributes("-topmost", True)
    w.after(2000, lambda: w.attributes("-topmost", False))
    w.after(20 * 60 * 1000, w.destroy)
    w.mainloop()


if __name__ == "__main__":
    main()
