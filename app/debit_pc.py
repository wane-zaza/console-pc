"""Monitoring PC : débit réseau de chaque programme (comme le Moniteur de ressources de Windows).

Windows ne publie ce débit que par son traceur d'événements (ETW, fournisseur Kernel-Network), réservé aux administrateurs et au groupe
« Utilisateurs du journal de performances » (accordé une fois : console_pc_eleve.ps1 -Action acces). Les autres compteurs essayés sont faux :
« Utilisation des données » de Windows compte 5 Mo pour 98 Mo reçus, et les entrées/sorties des processus ignorent le réseau.

L'écoute tourne dans un processus à part (ce fichier, « --ecouter ») : une erreur dans les appels à Windows n'arrête pas Monitoring PC.
Elle ne vit que pendant que l'onglet Réseau est ouvert."""
from __future__ import annotations

import asyncio
import ctypes
import json
import struct
import subprocess
import sys
import threading
import time

SESSION = "MonitoringPC-Debit"
FOURNISSEUR = struct.pack("<IHH8B", 0x7DD42A49, 0x5329, 0x4832, 0x8D, 0xFD, 0x43, 0xD9, 0x79, 0x15, 0x3A, 0x88)          # Microsoft-Windows-Kernel-Network
ENVOIS, RECEPTIONS = {10, 26, 42, 58}, {11, 27, 43, 59}          # TCP et UDP, IPv4 et IPv6
REFUS, DEJA = 5, 183
SILENCE_S, REESSAI_S = 20, 300


def lire_evenement(identifiant: int, donnees: bytes) -> tuple[int, int, int] | None:
    """(pid, octets reçus, octets envoyés), ou None si l'événement ne compte pas (autre type, ou échange à l'intérieur du PC)."""
    if identifiant not in ENVOIS and identifiant not in RECEPTIONS or len(donnees) < 20:
        return None
    pid, taille = struct.unpack_from("<II", donnees)
    v6 = identifiant in (26, 27, 58, 59)
    adresse = donnees[8:24] if v6 else donnees[8:12]
    if adresse == bytes(15) + b"\1" or not v6 and adresse[0] == 127:
        return None
    return (pid, taille, 0) if identifiant in RECEPTIONS else (pid, 0, taille)


# ------------------------------------------------------------------ processus d'écoute
def _proprietes() -> ctypes.Array:
    """EVENT_TRACE_PROPERTIES (x64 : 120 octets) suivi de la place pour le nom de la session."""
    p = ctypes.create_string_buffer(120 + 2 * 128)
    struct.pack_into("<I", p, 0, len(p))
    struct.pack_into("<II", p, 40, 1, 0x20000)                    # horloge, WNODE_FLAG_TRACED_GUID
    struct.pack_into("<IIIIII", p, 48, 64, 4, 32, 0, 0x100, 1)    # tampons (Ko, min, max), fichier, temps réel, vidage chaque seconde
    struct.pack_into("<I", p, 116, 120)                           # place du nom
    return p


def ecouter() -> None:
    api = ctypes.WinDLL("advapi32")
    u64, u32, ptr, txt = ctypes.c_uint64, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_wchar_p
    api.StartTraceW.argtypes = [ctypes.POINTER(u64), txt, ptr]
    api.ControlTraceW.argtypes = [u64, txt, ptr, u32]
    api.EnableTraceEx2.argtypes = [u64, ptr, u32, ctypes.c_ubyte, u64, u64, u32, ptr]
    api.OpenTraceW.argtypes, api.OpenTraceW.restype = [ptr], u64
    api.ProcessTrace.argtypes = [ctypes.POINTER(u64), u32, ptr, ptr]
    dire = lambda d: (sys.stdout.write(json.dumps(d) + "\n"), sys.stdout.flush())
    arreter = lambda: api.ControlTraceW(0, SESSION, _proprietes(), 1)
    poignee = u64()
    code = api.StartTraceW(ctypes.byref(poignee), SESSION, _proprietes())
    if code == DEJA:                                              # session laissée par un arrêt brutal
        arreter()
        code = api.StartTraceW(ctypes.byref(poignee), SESSION, _proprietes())
    if not code:
        code = api.EnableTraceEx2(poignee, ctypes.create_string_buffer(FOURNISSEUR, 16), 1, 4, 0xFFFFFFFFFFFFFFFF, 0, 0, None)
        if code:
            arreter()
    if code:
        dire({"erreur": code})
        return
    cumul: dict[int, list[int]] = {}
    verrou = threading.Lock()

    @ctypes.WINFUNCTYPE(None, ptr)
    def recu(adresse):                                            # EVENT_RECORD (x64)
        entete = ctypes.string_at(adresse, 104)
        taille, = struct.unpack_from("<H", entete, 86)
        donnees, = struct.unpack_from("<Q", entete, 96)
        e = lire_evenement(struct.unpack_from("<H", entete, 40)[0], ctypes.string_at(donnees, min(taille, 32)) if donnees else b"")
        if e:
            with verrou:
                c = cumul.setdefault(e[0], [0, 0])
                c[0] += e[1]
                c[1] += e[2]

    nom = ctypes.create_unicode_buffer(SESSION)
    fichier = ctypes.create_string_buffer(448)                    # EVENT_TRACE_LOGFILEW (x64)
    struct.pack_into("<Q", fichier, 8, ctypes.addressof(nom))
    struct.pack_into("<I", fichier, 28, 0x10000100)               # temps réel, format EVENT_RECORD
    struct.pack_into("<Q", fichier, 424, ctypes.cast(recu, ptr).value)
    flux = u64(api.OpenTraceW(fichier))
    if flux.value == 0xFFFFFFFFFFFFFFFF:
        arreter()
        dire({"erreur": -1})
        return
    threading.Thread(target=lambda: api.ProcessTrace(ctypes.byref(flux), 1, None, None), daemon=True).start()
    fin = threading.Event()
    threading.Thread(target=lambda: (sys.stdin.buffer.read(), fin.set()), daemon=True).start()          # Monitoring PC ferme le tuyau : on s'arrête
    t = time.monotonic()
    try:
        while not fin.wait(2):
            with verrou:
                pris = dict(cumul)
                cumul.clear()
            dt, t = time.monotonic() - t, time.monotonic()
            dire({"debits": {pid: [round(r / dt), round(e / dt)] for pid, (r, e) in pris.items()}})
    finally:
        arreter()


def dans_le_groupe() -> bool:
    """La session Windows en cours a-t-elle déjà le droit accordé ? (il ne prend effet qu'à la prochaine ouverture de session)"""
    sid, oui = ctypes.c_void_p(), ctypes.c_int()
    api = ctypes.WinDLL("advapi32")
    return bool(api.ConvertStringSidToSidW(ctypes.c_wchar_p("S-1-5-32-559"), ctypes.byref(sid)) and api.CheckTokenMembership(None, sid, ctypes.byref(oui)) and oui.value)


# ------------------------------------------------------------------ côté Monitoring PC
SUIVI: dict = {"proc": None, "demande": 0.0, "debits": {}, "erreur": None, "essai": -1e9, "recu": False}


async def _suivre() -> None:
    try:
        p = await asyncio.create_subprocess_exec(sys.executable, __file__, "--ecouter", stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                                 creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except OSError:
        SUIVI.update(erreur=-2, proc=None)
        return
    SUIVI["proc"] = p
    try:
        while time.monotonic() - SUIVI["demande"] < SILENCE_S:
            try:
                ligne = await asyncio.wait_for(p.stdout.readline(), 8)
            except asyncio.TimeoutError:
                break
            if not ligne:
                break
            d = json.loads(ligne)
            SUIVI.update(erreur=d.get("erreur"), recu=True, debits={int(k): v for k, v in (d.get("debits") or {}).items()})
            if d.get("erreur"):
                break
        else:
            SUIVI["essai"] = -1e9                                 # onglet refermé : la prochaine ouverture relance aussitôt
        if not SUIVI["recu"] and not SUIVI["erreur"]:
            SUIVI["erreur"] = -3
    finally:
        p.stdin.close()
        try:
            await asyncio.wait_for(p.wait(), 4)
        except asyncio.TimeoutError:
            p.kill()
        SUIVI.update(proc=None, debits={}, recu=False)


def mesurer(lancer) -> dict:
    """{"etat": ok | attente | refus | erreur, "debits": {pid: [reçus, envoyés] en octets/s}}. `lancer` : fonction qui démarre une tâche de fond."""
    SUIVI["demande"] = time.monotonic()
    if SUIVI["proc"] is None and time.monotonic() - SUIVI["essai"] > REESSAI_S:
        SUIVI.update(essai=time.monotonic(), erreur=None, proc=True)
        lancer(_suivre())
    e = SUIVI["erreur"]
    return {"etat": "refus" if e == REFUS else "erreur" if e else "ok" if SUIVI["recu"] else "attente", "debits": SUIVI["debits"]}


if __name__ == "__main__" and "--ecouter" in sys.argv:
    ecouter()
