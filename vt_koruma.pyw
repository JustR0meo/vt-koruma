"""
VT Koruma - Indirilen dosyalari VirusTotal ile tarar, panelden gosterir.
Sadece cift tikla: ilk acilista gerekli paketleri kendi kurar, VirusTotal API
anahtarini bir kez sorar, bilgisayarla birlikte baslamayi ayarlar ve paneli acar.
Sonraki acilislarda direkt panel acilir, uygulama tepside calismaya devam eder.
"""
import os, re, sys, time, json, socket, hashlib, shutil, subprocess, threading, queue, webbrowser
from pathlib import Path
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
import tkinter as tk


def _paketleri_kur():
    """Eksik paketleri otomatik kurar (komut yazmaya gerek yok)."""
    import importlib, importlib.util
    gerekli = {"requests": "requests", "watchdog": "watchdog", "pystray": "pystray",
               "PIL": "pillow", "winotify": "winotify", "webview": "pywebview"}
    eksik = [pip for mod, pip in gerekli.items() if importlib.util.find_spec(mod) is None]
    if not eksik:
        return
    pencere = tk.Tk()
    pencere.title("VT Koruma")
    pencere.configure(bg="#0f1218")
    pencere.protocol("WM_DELETE_WINDOW", lambda: None)
    tk.Label(pencere, text="İlk kurulum yapılıyor...\nGerekli paketler indiriliyor, 1-2 dakika sürebilir.",
             bg="#0f1218", fg="white", font=("Segoe UI", 11), padx=30, pady=24).pack()
    pencere.attributes("-topmost", True)
    pencere.update()
    d = subprocess.DEVNULL
    p = subprocess.Popen([sys.executable, "-m", "pip", "install", "--disable-pip-version-check", *eksik],
                         stdin=d, stdout=d, stderr=d, creationflags=0x08000000 if os.name == "nt" else 0)
    while p.poll() is None:
        pencere.update()
        time.sleep(0.1)
    pencere.destroy()
    importlib.invalidate_caches()
    for mod in ("requests", "watchdog"):
        if importlib.util.find_spec(mod) is None:
            from tkinter import messagebox
            k = tk.Tk()
            k.withdraw()
            messagebox.showerror("VT Koruma", "Gerekli paketler kurulamadı.\nİnternet bağlantını kontrol edip tekrar aç.")
            sys.exit(1)


_paketleri_kur()
import requests
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
try:
    from winotify import Notification
except ImportError:
    Notification = None

IZLENEN = [Path.home() / "Downloads"]
# Masaustunu de izlemek icin: IZLENEN.append(Path.home() / "Desktop")
KARANTINA = Path.home() / "Downloads" / "_Karantina"
YOK_SAY = {".crdownload", ".tmp", ".part", ".download", ".partial"}
DATA = Path.home() / ".vt_koruma"
HISTORY, CACHE, GUVENLI = DATA / "gecmis.json", DATA / "onbellek.json", DATA / "guvenli.json"
AYAR = DATA / "ayar.json"
EICAR = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
CACHE_GUN = 3
BILDIRIM_SURESI = 15
NORMAL_SINIR = 32 * 1024 * 1024
MAX_YUKLEME = 650 * 1024 * 1024
PANEL_PORT = 47654
PANEL_URL = f"http://127.0.0.1:{PANEL_PORT}"
VERSION = "1.0.0"
GITHUB_REPO = "JustR0meo/vt-koruma"   # kendi GitHub deposun (herkese acik olmali)
GITHUB_DAL = "main"
DOSYA_ADI = "vt_koruma.pyw"
GUNCELLEME_SAAT = 6
BASE = "https://www.virustotal.com/api/v3"
H = {"x-apikey": ""}

is_kuyrugu, sonuc_kuyrugu = queue.Queue(), queue.Queue()
KILIT = threading.Lock()
DURAKLAT, CIKIS = threading.Event(), threading.Event()
AKTIF = {}
guncelleme_kuyrugu = queue.Queue()
YENIDEN = threading.Event()
DURUM = {"yeni": None}
TEPSI = {}


def oku(yol, varsayilan):
    try:
        return json.loads(yol.read_text(encoding="utf-8"))
    except Exception:
        return varsayilan


def yaz(yol, veri):
    try:
        DATA.mkdir(exist_ok=True)
        yol.write_text(json.dumps(veri, ensure_ascii=False), encoding="utf-8")
    except OSError:
        pass


gecmis = oku(HISTORY, [])


def kayit_ekle(k):
    with KILIT:
        gecmis.append(k)
        del gecmis[:-500]
        yaz(HISTORY, gecmis)


def sha256(yol):
    h = hashlib.sha256()
    with open(yol, "rb") as f:
        for blok in iter(lambda: f.read(1 << 20), b""):
            h.update(blok)
    return h.hexdigest()


def dosya_hazir_mi(yol):
    onceki = -1
    for _ in range(120):
        try:
            boyut = yol.stat().st_size
            if boyut == onceki and boyut > 0:
                with open(yol, "ab"):
                    pass
                return True
            onceki = boyut
        except OSError:
            pass
        time.sleep(1)
    return False


def istek(fonk):
    for _ in range(5):
        r = fonk()
        if r.status_code != 429:
            return r
        time.sleep(60)
    return r


def vt_sorgula(yol, h):
    r = istek(lambda: requests.get(f"{BASE}/files/{h}", headers=H, timeout=30))
    if r.status_code == 200:
        return r.json()["data"]["attributes"]["last_analysis_stats"]
    if r.status_code != 404:
        r.raise_for_status()
    boyut = yol.stat().st_size
    if boyut > MAX_YUKLEME:
        return None
    url = f"{BASE}/files"
    if boyut > NORMAL_SINIR:   # buyuk dosya: ozel yukleme adresi
        u = istek(lambda: requests.get(f"{BASE}/files/upload_url", headers=H, timeout=30))
        u.raise_for_status()
        url = u.json()["data"]

    def yukle():
        with open(yol, "rb") as f:
            return requests.post(url, headers=H, files={"file": (yol.name, f)}, timeout=900)
    r = istek(yukle)
    r.raise_for_status()
    aid = r.json()["data"]["id"]
    for _ in range(40):
        time.sleep(15)
        a = istek(lambda: requests.get(f"{BASE}/analyses/{aid}", headers=H, timeout=30)).json()
        if a["data"]["attributes"]["status"] == "completed":
            return a["data"]["attributes"]["stats"]
    return None


def vt_istatistik(yol, h):
    c = oku(CACHE, {})
    kayit = c.get(h)
    if kayit and time.time() - kayit["t"] < CACHE_GUN * 86400:
        return kayit["stats"]
    stats = vt_sorgula(yol, h)
    if stats is not None:
        c[h] = {"stats": stats, "t": time.time()}
        yaz(CACHE, c)
    return stats


def geri_tasi(kaynak, hedef):
    hedef = Path(hedef)
    i = 1
    while hedef.exists():
        hedef = hedef.with_name(f"{hedef.stem} ({i}){hedef.suffix}")
        i += 1
    shutil.move(str(kaynak), str(hedef))
    return hedef


def isle(yol):
    if not dosya_hazir_mi(yol):
        return
    ad = yol.name
    AKTIF[ad] = time.time()
    try:
        KARANTINA.mkdir(exist_ok=True)
        k, i = KARANTINA / ad, 1
        while k.exists():
            k = KARANTINA / f"{yol.stem}_{i}{yol.suffix}"
            i += 1
        boyut = yol.stat().st_size
        try:
            shutil.move(str(yol), str(k))
        except OSError:
            return
        h = sha256(k)
        stats = hata = None
        liste = h in oku(GUVENLI, [])
        if not liste:
            try:
                stats = vt_istatistik(k, h)
            except Exception as e:
                hata = str(e)
        sonuc_kuyrugu.put(dict(orijinal=yol, k=k, ad=ad, boyut=boyut, h=h,
                               stats=stats, hata=hata, liste=liste))
    finally:
        AKTIF.pop(ad, None)


def surum_tuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", v))


def guncelleme_denetle(elle=False):
    """GitHub'daki dosyanin VERSION satirina bakar, yeniyse kendini degistirir."""
    if YENIDEN.is_set():
        return
    if GITHUB_REPO.startswith("KULLANICI_ADI"):
        if elle:
            guncelleme_kuyrugu.put(("hata", "GitHub deposu ayarlanmamış (GITHUB_REPO satırı)"))
        return
    try:
        url = f"https://raw.githubusercontent.com/{GITHUB_REPO}/{GITHUB_DAL}/{DOSYA_ADI}"
        r = requests.get(url, timeout=30)
        r.raise_for_status()
        kod = r.content.decode("utf-8")
        m = re.search(r'^VERSION = "([\d.]+)"', kod, re.M)
        if not m:
            raise ValueError("sürüm bilgisi bulunamadı")
        if surum_tuple(m.group(1)) <= surum_tuple(VERSION):
            if elle:
                guncelleme_kuyrugu.put(("guncel", VERSION))
            return
        compile(kod, DOSYA_ADI, "exec")          # bozuk dosyayi kurma
        yol = Path(__file__).resolve()
        shutil.copy2(yol, yol.with_suffix(".bak"))  # eski surum yedegi
        gecici = yol.with_suffix(".yeni")
        gecici.write_bytes(r.content)
        os.replace(gecici, yol)
        YENIDEN.set()
        guncelleme_kuyrugu.put(("kuruldu", m.group(1)))
    except Exception as e:
        if elle:
            guncelleme_kuyrugu.put(("hata", str(e)))


def guncelleme_dongusu():
    time.sleep(30)
    while not YENIDEN.is_set():
        guncelleme_denetle()
        time.sleep(GUNCELLEME_SAAT * 3600)


def tarayici_dongusu():
    while True:
        yol = is_kuyrugu.get()
        try:
            isle(yol)
        except Exception as e:
            print("Hata:", e)


class Izleyici(FileSystemEventHandler):
    def _ekle(self, p):
        p = Path(p)
        if DURAKLAT.is_set():
            return
        if p.is_file() and p.suffix.lower() not in YOK_SAY and KARANTINA not in p.parents:
            is_kuyrugu.put(p)

    def on_created(self, e):
        if not e.is_directory:
            self._ekle(e.src_path)

    def on_moved(self, e):
        if not e.is_directory:
            self._ekle(e.dest_path)


# ---------- Bildirim ve soru pencereleri ----------
def toast(root, baslik, metin, renk):
    t = tk.Toplevel(root)
    t.overrideredirect(True)
    t.attributes("-topmost", True)
    t.configure(bg=renk)
    tk.Label(t, text=f"{baslik}\n{metin}", bg=renk, fg="white",
             font=("Segoe UI", 10, "bold"), padx=16, pady=10, justify="left").pack()
    t.update_idletasks()
    t.geometry(f"+{t.winfo_screenwidth() - t.winfo_width() - 20}+{t.winfo_screenheight() - t.winfo_height() - 70}")
    t.bind("<Button-1>", lambda e: t.destroy())
    t.after(BILDIRIM_SURESI * 1000, t.destroy)


def bildir(root, baslik, metin):
    if Notification:
        try:
            Notification(app_id="VT Koruma", title=baslik, msg=metin, duration="long").show()
            return
        except Exception:
            pass
    toast(root, baslik, metin, "#1e8e3e")


def uyari_sesi():
    try:
        import winsound
        winsound.MessageBeep(winsound.MB_ICONHAND)
    except Exception:
        pass


def karar_sor(root, baslik, metin):
    sec = {"v": "sil"}
    t = tk.Toplevel(root)
    t.title(baslik)
    t.attributes("-topmost", True)
    t.resizable(False, False)
    t.configure(bg="#1b1f2a")
    tk.Label(t, text=metin, bg="#1b1f2a", fg="white", font=("Segoe UI", 10),
             justify="left", padx=22, pady=18).pack()
    f = tk.Frame(t, bg="#1b1f2a")
    f.pack(pady=(0, 16))

    def bas(v):
        sec["v"] = v
        t.destroy()
    ilk = None
    for yazi, v, renk in (("Sil (önerilen)", "sil", "#d93025"), ("İzin ver", "izin", "#5f6368"),
                          ("İzin ver, bir daha sorma", "hep", "#5f6368")):
        b = tk.Button(f, text=yazi, command=lambda v=v: bas(v), bg=renk, fg="white",
                      relief="flat", padx=12, pady=6)
        b.pack(side="left", padx=6)
        ilk = ilk or b
    ilk.focus_set()
    t.protocol("WM_DELETE_WINDOW", lambda: bas("sil"))
    t.grab_set()
    root.wait_window(t)
    return sec["v"]


def sonuc_isle(root, s):
    k, st, ad = s["k"], s["stats"], s["ad"]
    kayit = dict(id=int(time.time() * 1000), ad=ad, yol=str(s["orijinal"]), boyut=s["boyut"],
                 hash=s["h"], kotu=0, supheli=0, toplam=0, karar="otomatik", zaman=time.time())
    if s["liste"]:
        kayit["durum"] = "guvenli_liste"
    elif st is None:
        kayit["durum"] = "taranamadi"
    else:
        kayit["kotu"] = st.get("malicious", 0)
        kayit["supheli"] = st.get("suspicious", 0)
        kayit["toplam"] = sum(st.get(x, 0) for x in ("malicious", "suspicious", "harmless", "undetected"))
        kayit["durum"] = "zararli" if kayit["kotu"] else "supheli" if kayit["supheli"] else "temiz"
    d = kayit["durum"]
    if d in ("temiz", "guvenli_liste"):
        kayit["yol"] = str(geri_tasi(k, s["orijinal"]))
        bildir(root, "GÜVENİLİR", f"{ad}\n" + ("Güvenli listende" if s["liste"] else f"0/{kayit['toplam']} motor tehdit buldu"))
    else:
        uyari_sesi()
        if d == "taranamadi":
            metin = f"{ad}\n\nTaranamadı ({s['hata'] or 'dosya çok büyük / sonuç gelmedi'}).\nNe yapılsın?"
            baslik = "VT Koruma - Belirsiz"
        else:
            metin = (f"{ad}\n\n{kayit['kotu']} motor ZARARLI, {kayit['supheli']} motor ŞÜPHELİ "
                     f"buldu ({kayit['toplam']} motor).\nNe yapılsın?")
            baslik = "VT Koruma - GÜVENİLİR DEĞİL"
        v = karar_sor(root, baslik, metin)
        if v == "sil":
            try:
                k.unlink()
            except OSError:
                pass
            kayit["karar"] = "silindi"
        else:
            kayit["yol"] = str(geri_tasi(k, s["orijinal"]))
            kayit["karar"] = "izin"
            if v == "hep":
                yaz(GUVENLI, oku(GUVENLI, []) + [s["h"]])
                kayit["karar"] = "hep"
    kayit_ekle(kayit)


def sonuclari_isle(root):
    if CIKIS.is_set():
        root.quit()
        return
    while True:
        try:
            s = sonuc_kuyrugu.get_nowait()
        except queue.Empty:
            break
        try:
            sonuc_isle(root, s)
        except Exception as e:
            print("Hata:", e)
    while True:
        try:
            tur, bilgi = guncelleme_kuyrugu.get_nowait()
        except queue.Empty:
            break
        if tur == "kuruldu":
            DURUM["yeni"] = bilgi
        elif tur == "guncel":
            bildir(root, "VT Koruma", f"Zaten güncel (sürüm {bilgi}).")
        else:
            bildir(root, "Güncelleme denetlenemedi", bilgi)
    if DURUM["yeni"] and not AKTIF and sonuc_kuyrugu.empty() and is_kuyrugu.empty():
        DURAKLAT.set()     # tarama bitti, yeni dosya alma, yeniden basla
        bildir(root, "Güncelleme yüklendi", f"Sürüm {DURUM['yeni']} kuruldu, uygulama yeniden başlıyor.")
        root.after(2500, root.quit)
        return
    root.after(1000, sonuclari_isle, root)


# ---------- Panel sunucusu ----------
class PanelIstek(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/api/veri"):
            with KILIT:
                veri = {"kayitlar": gecmis[::-1], "taraniyor": list(AKTIF.keys()),
                        "duraklatildi": DURAKLAT.is_set(), "surum": VERSION}
            govde, tip = json.dumps(veri, ensure_ascii=False).encode(), "application/json"
        elif self.path == "/":
            govde, tip = PANEL_HTML.encode(), "text/html"
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", tip + "; charset=utf-8")
        self.send_header("Content-Length", str(len(govde)))
        self.end_headers()
        self.wfile.write(govde)

    def log_message(self, *a):
        pass


def panel_baslat():
    try:
        sunucu = ThreadingHTTPServer(("127.0.0.1", PANEL_PORT), PanelIstek)
    except OSError:
        return
    threading.Thread(target=sunucu.serve_forever, daemon=True).start()


# ---------- Panel penceresi (normal uygulama gibi) ----------
def panel_ac():
    """Paneli ayri bir islemde, kendi penceresinde acar."""
    pyw = Path(sys.executable).with_name("pythonw.exe")
    exe = str(pyw if pyw.exists() else sys.executable)
    bayrak = 0x08000000 if os.name == "nt" else 0   # konsol penceresi acma
    subprocess.Popen([exe, str(Path(__file__).resolve()), "--panel"], creationflags=bayrak)


def panel_penceresi():
    try:
        import webview
    except ImportError:
        webbrowser.open(PANEL_URL)    # pywebview yoksa tarayici
        return
    webview.create_window("VT Koruma", PANEL_URL, width=1000, height=740,
                          min_size=(520, 480), background_color="#0f1218")
    webview.start()


# ---------- Sistem tepsisi ----------
def tepsi_baslat():
    try:
        import pystray
        from PIL import Image, ImageDraw
    except ImportError:
        print("Tepsi icin: pip install pystray pillow")
        return
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.ellipse((2, 2, 62, 62), fill=(30, 142, 62, 255))
    d.line((18, 34, 28, 44, 46, 22), fill="white", width=7)

    def duraklat(icon, item):
        DURAKLAT.clear() if DURAKLAT.is_set() else DURAKLAT.set()

    def baslangic_degistir(icon, item):
        otomatik_baslat_kaldir() if VBS.exists() else otomatik_baslat_kur()

    def cik(icon, item):
        CIKIS.set()
        icon.stop()
    menu = pystray.Menu(
        pystray.MenuItem("Paneli aç", lambda i, m: panel_ac(), default=True),
        pystray.MenuItem("Bilgisayarla birlikte başlat", baslangic_degistir, checked=lambda i: VBS.exists()),
        pystray.MenuItem("Korumayı duraklat", duraklat, checked=lambda i: DURAKLAT.is_set()),
        pystray.MenuItem("Güncellemeyi denetle", lambda i, m: threading.Thread(
            target=guncelleme_denetle, args=(True,), daemon=True).start()),
        pystray.MenuItem(f"Sürüm {VERSION}", lambda i, m: None, enabled=False),
        pystray.MenuItem("Çıkış", cik))
    TEPSI["ikon"] = pystray.Icon("vt_koruma", img, "VT Koruma", menu)
    TEPSI["ikon"].run_detached()


# ---------- Otomatik baslatma ----------
STARTUP = Path(os.environ.get("APPDATA", "")) / "Microsoft/Windows/Start Menu/Programs/Startup"
VBS = STARTUP / "vt_koruma.vbs"


def otomatik_baslat_kur():
    pyw = Path(sys.executable).with_name("pythonw.exe")
    if not pyw.exists():
        pyw = Path(sys.executable)
    VBS.write_text('CreateObject("Wscript.Shell").Run """%s"" ""%s"" --sessiz", 0, False\n'
                   % (pyw, Path(__file__).resolve()), encoding="utf-8")
    print("Otomatik baslatma eklendi:", VBS)


def otomatik_baslat_kaldir():
    if VBS.exists():
        VBS.unlink()
    print("Otomatik baslatma kaldirildi.")


def anahtar_gecerli(k):
    try:
        r = requests.get(f"{BASE}/files/{EICAR}", headers={"x-apikey": k}, timeout=15)
        return r.status_code != 401
    except Exception:
        return True


def anahtar_al():
    """API anahtarini ilk acilista bir kez sorar ve kaydeder."""
    from tkinter import simpledialog, messagebox
    ayar = oku(AYAR, {})
    key = os.environ.get("VT_API_KEY") or ayar.get("api_key")
    if key:
        return key
    k = tk.Tk()
    k.withdraw()
    k.attributes("-topmost", True)
    webbrowser.open("https://www.virustotal.com/gui/my-apikey")
    while True:
        key = simpledialog.askstring(
            "VT Koruma - Kurulum",
            "Açılan VirusTotal sayfasında (ücretsiz hesapla giriş yap)\n"
            "API Key'ini kopyalayıp aşağıya yapıştır:", parent=k)
        if not key:
            k.destroy()
            return None
        key = key.strip()
        if anahtar_gecerli(key):
            ayar["api_key"] = key
            yaz(AYAR, ayar)
            k.destroy()
            return key
        messagebox.showerror("VT Koruma", "Bu anahtar geçersiz görünüyor, tekrar dene.", parent=k)


def ilk_kurulum():
    ayar = oku(AYAR, {})
    try:
        if not ayar.get("baslangic_ayarlandi"):
            otomatik_baslat_kur()          # ilk acilista bir kez kendiliginden
            ayar["baslangic_ayarlandi"] = True
            yaz(AYAR, ayar)
        elif VBS.exists():
            otomatik_baslat_kur()          # dosya tasindiysa yolu guncelle
    except OSError:
        pass


def yeniden_baslat():
    pyw = Path(sys.executable).with_name("pythonw.exe")
    exe = str(pyw if pyw.exists() else sys.executable)
    subprocess.Popen([exe, str(Path(__file__).resolve()), "--sessiz", "--yeniden"],
                     creationflags=0x08000000 if os.name == "nt" else 0)


def tek_kopya():
    k = socket.socket()
    try:
        k.bind(("127.0.0.1", 47653))
    except OSError:
        return None
    return k


def main():
    if "--kur" in sys.argv:
        return otomatik_baslat_kur()
    if "--kaldir" in sys.argv:
        return otomatik_baslat_kaldir()
    if "--panel" in sys.argv:
        return panel_penceresi()
    kilit = tek_kopya()
    if kilit is None and "--yeniden" in sys.argv:   # guncelleme sonrasi: eskisi kapanana kadar bekle
        for _ in range(20):
            time.sleep(0.5)
            kilit = tek_kopya()
            if kilit:
                break
    if kilit is None:          # zaten calisiyor: sadece paneli ac
        return panel_penceresi()
    anahtar = anahtar_al()
    if not anahtar:
        return
    H["x-apikey"] = anahtar
    ilk_kurulum()
    obs = Observer()
    for k in IZLENEN:
        obs.schedule(Izleyici(), str(k), recursive=False)
    obs.start()
    threading.Thread(target=tarayici_dongusu, daemon=True).start()
    threading.Thread(target=guncelleme_dongusu, daemon=True).start()
    panel_baslat()
    tepsi_baslat()
    if "--sessiz" not in sys.argv:   # otomatik baslatmada pencere acma
        panel_ac()
    root = tk.Tk()
    root.withdraw()
    root.attributes("-topmost", True)
    print("VT Koruma calisiyor. Panel:", PANEL_URL)
    root.after(1000, sonuclari_isle, root)
    try:
        root.mainloop()
    finally:
        obs.stop()
    if TEPSI.get("ikon"):
        TEPSI["ikon"].stop()
    if YENIDEN.is_set():
        kilit.close()
        yeniden_baslat()
    os._exit(0)


PANEL_HTML = r'''<!doctype html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>VT Koruma</title>
<style>
:root{--bg:#0f1218;--card:#181d27;--line:#262d3b;--tx:#e6e9ef;--mu:#8b93a5;--ok:#34c759;--bad:#ff5a5f;--warn:#f5a524;--ac:#5b8cff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--tx);font:15px/1.4 "Segoe UI",system-ui,sans-serif}
.w{max-width:960px;margin:0 auto;padding:28px 20px 60px}
header{display:flex;align-items:center;gap:12px;margin-bottom:24px}
.logo{width:42px;height:42px;border-radius:12px;background:linear-gradient(135deg,#34c759,#1e8e3e);display:grid;place-items:center;font-size:22px}
h1{font-size:22px;margin:0}.sub{color:var(--mu);font-size:13px}
.pill{margin-left:auto;padding:6px 12px;border-radius:99px;font-size:13px;background:#1e8e3e33;color:var(--ok)}.pill.off{background:#f5a52433;color:var(--warn)}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:20px}
.st{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px}.st b{display:block;font-size:28px}.st span{color:var(--mu);font-size:13px}
.bar{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px}
.tab{background:none;border:1px solid var(--line);color:var(--mu);padding:7px 14px;border-radius:99px;cursor:pointer;font:inherit;font-size:13px}.tab.on{background:var(--ac);border-color:var(--ac);color:#fff}
input{margin-left:auto;background:var(--card);border:1px solid var(--line);color:var(--tx);padding:8px 14px;border-radius:99px;font:inherit;font-size:13px;min-width:180px}
.scan{background:#5b8cff22;border:1px solid #5b8cff55;color:#9db9ff;padding:10px 14px;border-radius:12px;margin-bottom:12px;font-size:14px}
.row{display:flex;align-items:center;gap:14px;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:12px 16px;margin-bottom:8px}
.ic{width:38px;height:38px;border-radius:50%;display:grid;place-items:center;font-weight:700;flex:none}
.ok .ic{background:#34c75922;color:var(--ok)}.bad .ic{background:#ff5a5f22;color:var(--bad)}.warn .ic{background:#f5a52422;color:var(--warn)}
.in{min-width:0;flex:1}.nm{font-weight:600}.mt{color:var(--mu);font-size:12px}.nm,.mt{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.rt{text-align:right;flex:none;font-size:13px}.rt b{display:block}.ok .rt b{color:var(--ok)}.bad .rt b{color:var(--bad)}.warn .rt b{color:var(--warn)}
a{color:var(--ac);text-decoration:none;font-size:12px}.empty{text-align:center;color:var(--mu);padding:50px 0}
</style></head><body><div class="w">
<header><div class="logo">🛡️</div><div><h1>VT Koruma</h1><div class="sub" id="sv">İndirdiğin dosyaların VirusTotal sonuçları</div></div><div id="pill" class="pill">Koruma aktif</div></header>
<div id="stats" class="stats"></div><div id="scan"></div>
<div class="bar"><span id="tabs" class="bar" style="margin:0"></span><input placeholder="Dosya ara..." oninput="Q=this.value.toLowerCase();ciz()"></div>
<div id="list"></div></div>
<script>
let V={kayitlar:[],taraniyor:[],duraklatildi:false},F='hepsi',Q='';
const G={temiz:['ok','Temiz'],guvenli_liste:['ok','Güvenli listede'],zararli:['bad','Zararlı'],supheli:['warn','Şüpheli'],taranamadi:['warn','Taranamadı']};
const IC={ok:'✓',bad:'!',warn:'?'},K={izin:'İzin verildi',silindi:'Silindi',hep:'Güvenli listeye eklendi',otomatik:''};
const esc=s=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const boy=b=>b<1024?b+' B':b<1048576?(b/1024).toFixed(0)+' KB':b<1073741824?(b/1048576).toFixed(1)+' MB':(b/1073741824).toFixed(2)+' GB';
const grup=d=>d=='temiz'||d=='guvenli_liste'?'temiz':d=='taranamadi'?'belirsiz':'tehlikeli';
function ciz(){
 const k=V.kayitlar,c=g=>k.filter(x=>grup(x.durum)==g).length,$=i=>document.getElementById(i);
 $('pill').textContent=V.duraklatildi?'Duraklatıldı':'Koruma aktif';$('pill').className='pill'+(V.duraklatildi?' off':'');
 $('sv').textContent='İndirdiğin dosyaların VirusTotal sonuçları · v'+(V.surum||'');
 $('stats').innerHTML=[['Taranan dosya',k.length],['Temiz',c('temiz')],['Tehlikeli / şüpheli',c('tehlikeli')],['Taranamadı',c('belirsiz')]].map(a=>`<div class="st"><b>${a[1]}</b><span>${a[0]}</span></div>`).join('');
 $('scan').innerHTML=V.taraniyor.length?`<div class="scan">⏳ Taranıyor: ${V.taraniyor.map(esc).join(', ')}</div>`:'';
 $('tabs').innerHTML=[['hepsi','Tümü'],['temiz','Temiz'],['tehlikeli','Tehlikeli'],['belirsiz','Taranamadı']].map(t=>`<button class="tab${F==t[0]?' on':''}" onclick="F='${t[0]}';ciz()">${t[1]}</button>`).join('');
 const l=k.filter(x=>(F=='hepsi'||grup(x.durum)==F)&&x.ad.toLowerCase().includes(Q));
 $('list').innerHTML=l.length?l.map(x=>{const g=G[x.durum];return `<div class="row ${g[0]}"><div class="ic">${IC[g[0]]}</div><div class="in"><div class="nm" title="${esc(x.ad)}">${esc(x.ad)}</div><div class="mt" title="${esc(x.yol)}">${boy(x.boyut)} · ${new Date(x.zaman*1000).toLocaleString('tr-TR')}${K[x.karar]?' · '+K[x.karar]:''}</div></div><div class="rt"><b>${g[1]}${x.toplam?' '+(x.kotu+x.supheli)+'/'+x.toplam:''}</b><a href="https://www.virustotal.com/gui/file/${x.hash}" target="_blank">VirusTotal ↗</a></div></div>`}).join(''):'<div class="empty">Kayıt yok</div>';
}
async function yukle(){try{V=await(await fetch('/api/veri')).json();ciz()}catch(e){}}
yukle();setInterval(yukle,3000);
</script></body></html>'''


if __name__ == "__main__":
    main()
