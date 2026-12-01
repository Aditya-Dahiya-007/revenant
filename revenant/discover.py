"""Find every Chromium browser profile on the machine, for every user account we can read.

Works on macOS, Windows and Linux. For each profile it reports the browser, the user
account, the folder name, the name shown in the browser's profile menu, when its History
file was last written, whether the browser marks it as the last used profile, where its
disk cache is, and whether the browser seems to be running.

Two environment variables exist for testing only:
    REVENANT_SYSTEM      pretend to be "Darwin", "Windows" or "Linux"
    REVENANT_USERS_ROOT  folder that holds the user home folders (e.g. C:\\Users)
"""

import getpass
import json
import os
import platform

from .timeutil import unix_to_dt

# user-data-dir of each browser, relative to a user's home folder
BROWSERS = {
    "Google Chrome": {
        "Darwin": ("Library", "Application Support", "Google", "Chrome"),
        "Windows": ("AppData", "Local", "Google", "Chrome", "User Data"),
        "Linux": (".config", "google-chrome"),
    },
    "Brave": {
        "Darwin": ("Library", "Application Support", "BraveSoftware", "Brave-Browser"),
        "Windows": ("AppData", "Local", "BraveSoftware", "Brave-Browser", "User Data"),
        "Linux": (".config", "BraveSoftware", "Brave-Browser"),
    },
    "Microsoft Edge": {
        "Darwin": ("Library", "Application Support", "Microsoft Edge"),
        "Windows": ("AppData", "Local", "Microsoft", "Edge", "User Data"),
        "Linux": (".config", "microsoft-edge"),
    },
    "Chromium": {
        "Darwin": ("Library", "Application Support", "Chromium"),
        "Windows": ("AppData", "Local", "Chromium", "User Data"),
        "Linux": (".config", "chromium"),
    },
}
SKIP_HOMES = {"Shared", "Guest", "Public", "Default", "Default User", "All Users",
              "defaultuser0", "WDAGUtilityAccount", "lost+found"}


def system():
    return os.environ.get("REVENANT_SYSTEM") or platform.system()


def is_admin():
    try:
        if system() == "Windows" and os.name == "nt":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def user_homes():
    """(user name, home folder) for every account folder on the machine.

    The current user always comes first. Other users' folders are only readable when
    running as administrator/root (and, on macOS, with Full Disk Access).
    """
    sysname = system()
    current = os.path.expanduser("~")
    homes = [(getpass.getuser(), current)]
    root = os.environ.get("REVENANT_USERS_ROOT")
    if not root:
        if sysname == "Darwin":
            root = "/Users"
        elif sysname == "Windows":
            root = os.path.join(os.environ.get("SystemDrive", "C:") + os.sep, "Users")
        else:
            root = "/home"
    try:
        names = sorted(os.listdir(root))
    except OSError:
        names = []
    for name in names:
        path = os.path.join(root, name)
        if name.startswith(".") or name in SKIP_HOMES or not os.path.isdir(path):
            continue
        if os.path.abspath(path) != os.path.abspath(current):
            homes.append((name, path))
    if sysname == "Linux" and os.path.isdir("/root") and current != "/root":
        homes.append(("root", "/root"))
    return homes


def cache_dir_for(profile_dir):
    """Locate the disk cache of a profile.

    Windows (and custom --user-data-dir profiles) keep it inside the profile. macOS keeps
    it under ~/Library/Caches/..., Linux under ~/.cache/...
    """
    inside = os.path.join(profile_dir, "Cache", "Cache_Data")
    if os.path.isdir(inside):
        return inside
    swaps = [(os.path.join("Library", "Application Support"), os.path.join("Library", "Caches")),
             (os.sep + ".config" + os.sep, os.sep + ".cache" + os.sep)]
    for old, new in swaps:
        if old in profile_dir:
            alt = os.path.join(profile_dir.replace(old, new, 1), "Cache", "Cache_Data")
            if os.path.isdir(alt):
                return alt
    return None


def browser_running(user_data_dir):
    """Best-effort, read-only check whether a browser has this user-data-dir open."""
    if os.path.lexists(os.path.join(user_data_dir, "SingletonLock")):  # macOS / Linux
        return True
    lock = os.path.join(user_data_dir, "lockfile")                       # Windows
    if os.path.exists(lock):
        try:
            with open(lock, "rb"):
                pass
        except PermissionError:
            return True   # Chrome holds it open without sharing while running
    return False


def _local_state(user_data_dir):
    try:
        with open(os.path.join(user_data_dir, "Local State"), encoding="utf-8") as f:
            state = json.load(f).get("profile", {})
        return state.get("info_cache", {}), state.get("last_used")
    except (OSError, ValueError, AttributeError):
        return {}, None


def profiles_in(user_data_dir, browser, user):
    """Profiles inside one user-data-dir. Raises PermissionError if it cannot be listed."""
    info, last_used = _local_state(user_data_dir)
    running = browser_running(user_data_dir)
    found = []
    for name in sorted(os.listdir(user_data_dir)):
        path = os.path.join(user_data_dir, name)
        hist = os.path.join(path, "History")
        if name == "System Profile" or not os.path.isfile(hist):
            continue
        try:
            modified = unix_to_dt(os.stat(hist).st_mtime)
        except OSError:
            modified = None
        found.append({
            "browser": browser, "user": user, "folder": name,
            "display": (info.get(name) or {}).get("name", ""),
            "path": path, "user_data_dir": user_data_dir,
            "history_modified": modified, "last_used": name == last_used,
            "cache_dir": cache_dir_for(path), "running": running, "status": "ok",
        })
    return found


def discover(extra_user_data_dirs=(), browsers=None, current_user_only=False):
    """Return a list of profile dicts plus entries with status 'access denied'."""
    sysname = system()
    results = []
    homes = user_homes()
    if current_user_only:
        homes = homes[:1]
    for user, home in homes:
        for browser, rels in BROWSERS.items():
            if browsers and not any(b.lower() in browser.lower() for b in browsers):
                continue
            rel = rels.get(sysname)
            if not rel:
                continue
            udd = os.path.join(home, *rel)
            try:
                exists = os.path.isdir(udd)
            except OSError:
                exists = False
            if not exists:
                continue
            try:
                results.extend(profiles_in(udd, browser, user))
            except PermissionError:
                results.append({"browser": browser, "user": user, "folder": "", "display": "",
                                "path": udd, "user_data_dir": udd, "history_modified": None,
                                "last_used": False, "cache_dir": None, "running": False,
                                "status": "access denied"})
        # Another user's data folder we cannot look into (no admin rights)
        if user != homes[0][0]:
            first = {(rels.get(sysname) or ("",))[0] for rels in BROWSERS.values()}
            for top in sorted(first):
                try:
                    os.listdir(os.path.join(home, top) if top else home)
                except PermissionError:
                    results.append({"browser": "(all browsers)", "user": user, "folder": "",
                                    "display": "", "path": os.path.join(home, top),
                                    "user_data_dir": home, "history_modified": None,
                                    "last_used": False, "cache_dir": None, "running": False,
                                    "status": "access denied"})
                except OSError:
                    pass
    for udd in extra_user_data_dirs:
        udd = os.path.abspath(os.path.expanduser(udd))
        browser = _guess_browser(udd)
        if os.path.isfile(os.path.join(udd, "History")):   # a profile folder was given
            udd_parent = os.path.dirname(udd)
            found = [p for p in profiles_in(udd_parent, browser, getpass.getuser())
                     if os.path.abspath(p["path"]) == udd]
        else:
            found = profiles_in(udd, browser, getpass.getuser())
        known = {os.path.abspath(r["path"]) for r in results}
        results.extend(p for p in found if os.path.abspath(p["path"]) not in known)
    return results


def _guess_browser(path):
    p = path.lower()
    for key, name in (("brave", "Brave"), ("edge", "Microsoft Edge"), ("chromium", "Chromium"),
                      ("chrome", "Google Chrome")):
        if key in p:
            return name
    return "Chromium-based"


def problem_hint(sysname=None):
    sysname = sysname or system()
    if sysname == "Darwin":
        return ("macOS blocked access. Give the terminal app Full Disk Access (System Settings > "
                "Privacy & Security > Full Disk Access), reopen it, and run again. To include other "
                "user accounts, also run with sudo.")
    if sysname == "Windows":
        return ("Windows blocked access. To include other user accounts, right-click the launcher "
                "and choose 'Run as administrator'.")
    return "Access denied. Run with sudo to include other user accounts."
