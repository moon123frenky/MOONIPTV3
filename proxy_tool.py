import os
import sys
import uuid
import hashlib
import platform
from datetime import datetime, timedelta
import configparser
import asyncio
import aiohttp
import aiohttp_socks
import time
import re
import threading
import subprocess
import importlib
from queue import Queue, Empty
from pathlib import Path
import logging
import base64
import json
import hmac

# GUI imports
import customtkinter as ctk
from tkinter import messagebox, filedialog

# Windows registry optional
try:
    import winreg
except Exception:
    winreg = None

# ==================== Optional auto-install (samo ako je nužno) ====================
needed = ["aiohttp", "aiohttp_socks", "tqdm", "telebot", "customtkinter"]
flag_file = "modules_installed.flag"
if not os.path.exists(flag_file):
    for m in needed:
        try:
            importlib.import_module(m)
        except ImportError:
            try:
                print(f"Instalacija modula: {m}")
                subprocess.check_call([sys.executable, "-m", "pip", "install", m])
            except Exception as e:
                print(f"Ne mogu automatski instalirati {m}: {e}")
    try:
        with open(flag_file, "w") as f:
            f.write("installed")
    except Exception:
        pass

# sada pokušaj importati dodatke koji trebaju runtime
try:
    from fake_useragent import UserAgent
    _HAS_FAKE_UA = True
except Exception:
    # Fallback klasa
    class UserAgent:
        def random(self):
            fallbacks = [
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36"
            ]
            import random
            return random.choice(fallbacks)
    _HAS_FAKE_UA = False

# tqdm pojednostavljeno
_HAS_TQDM = False

try:
    import telebot
    _HAS_TELEBOT = True
except Exception:
    telebot = None
    _HAS_TELEBOT = False

# ==================== Logging (konzola + GUI queue) ====================
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

# ============================== Konstante ====================================
LICENSE_FILE = "licenca.ini"
TRIAL_DAYS = 1
OUTPUT_DIR = Path("output")
OUTPUT_DIR.mkdir(exist_ok=True)

# pattern za proxy (IP:PORT)
UZORAK = r'\d{1,3}(?:\.\d{1,3}){3}\:\d{1,6}'

# kontrola konkurentnosti
GLOBAL_SEMAPHORE_LIMIT = 100

# ========================= Utility: MAC + hash =================================
def get_mac_address():
    """
    Pokušaj dohvaćanja MAC adrese s više fallback metoda. Ako ne uspije, vraća "unknown".
    """
    try:
        node = uuid.getnode()
        # ako najniži bit je 1 => lokalno generirana MAC
        if (node >> 40) & 0x01:
            raise ValueError("uuid.getnode returned random MAC")
        mac = ':'.join(['{:02x}'.format((node >> ele) & 0xff)
                        for ele in range(0, 8*6, 8)][::-1])
        return mac.lower()
    except Exception:
        try:
            plat = platform.system().lower()
            if plat.startswith("win"):
                out = os.popen("getmac").read()
                for line in out.splitlines():
                    if line.strip() and "-" in line:
                        mac = line.split()[0].strip().replace("-", ":").lower()
                        return mac
            else:
                out = os.popen("/sbin/ifconfig -a 2>/dev/null || ip link").read()
                m = re.search(r"(?:ether|link/ether)\s+([0-9a-f:]{11,17})", out, re.I)
                if m:
                    return m.group(1).lower()
        except Exception:
            pass
    return "unknown"

def hash_mac(mac, pepper=None):
    data = (mac or "").strip().lower().encode("utf-8")
    if pepper:
        data += pepper.encode("utf-8")
    return hashlib.sha256(data).hexdigest()

# Windows-specific hardware ID functions
def get_machine_guid():
    try:
        reg = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Cryptography")
        value, _ = winreg.QueryValueEx(reg, "MachineGuid")
        winreg.CloseKey(reg)
        return value.strip()
    except:
        return "unknown_guid"

def wmic(cmd):
    try:
        result = subprocess.check_output(
            ["wmic"] + cmd.split(),
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL
        ).decode().split("\n")[1].strip()
        return result if result else "unknown"
    except:
        return "unknown"

# ============================ TrialLicenseManager =============================
from enum import Enum
from dataclasses import dataclass

class LicenseStatus(Enum):
    VALID = 'valid'
    EXPIRED = 'expired'
    INVALID = 'invalid'
    TAMPERED = 'tampered'
    FIRST_RUN = 'first_run'

@dataclass
class ValidationResult:
    status: LicenseStatus
    days_remaining: int = 0
    message: str = ''
    hardware_id: str = ''

class TrialLicenseManager:
    """Upravitelj probnim licencama (koristi file + opcionalno Windows registar)."""

    def __init__(self, trial_days: int = 30, app_name: str = 'ProxyToolsSuite', pepper: str = None):
        self.trial_days = trial_days
        self.app_name = app_name
        self.registry_key = f'SOFTWARE\\{self.app_name}'
        self.license_file = os.path.join(os.path.expanduser('~'), '.proxy_tools_license')  # hidden file in home
        self.pepper = pepper

    def get_hardware_id(self) -> str:
        """Generira hardverski ID koristeći MAC i platform info."""
        try:
            if platform.system() == 'Windows':
                # Use Windows-specific method
                cpu = wmic("cpu get ProcessorId")
                disk = wmic("diskdrive get SerialNumber")
                guid = get_machine_guid()
                raw = f"{cpu}-{disk}-{guid}"
                return hashlib.sha256(raw.encode()).hexdigest()[:32]
            else:
                # Use cross-platform method
                mac = get_mac_address()
                machine = platform.machine() or ""
                processor = platform.processor() or ""
                system = platform.system() or ""
                raw = f"{machine}-{processor}-{system}-{mac}"
                return hashlib.sha256((raw + (self.pepper or "")).encode()).hexdigest()[:16]
        except Exception as e:
            return hashlib.sha256(str(e).encode()).hexdigest()[:16]

    def _write_to_registry(self, key: str, value: str) -> bool:
        """Piše u Windows registar (ako dostupan)."""
        if not winreg or platform.system() != 'Windows':
            return False

        try:
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, self.registry_key) as reg_key:
                winreg.SetValueEx(reg_key, key, 0, winreg.REG_SZ, value)
            return True
        except Exception:
            return False

    def _read_from_registry(self, key: str) -> str | None:
        """Čita iz Windows registra (ako dostupan)."""
        if not winreg or platform.system() != 'Windows':
            return None

        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.registry_key) as reg_key:
                value, _ = winreg.QueryValueEx(reg_key, key)
                return value
        except Exception:
            return None

    def _write_to_file(self, data: dict) -> bool:
        """Piše podatke licence u datoteku (s base64 enkodiranjem)."""
        try:
            encoded_data = base64.b64encode(json.dumps(data).encode()).decode()
            with open(self.license_file, 'w', encoding='utf-8') as f:
                f.write(encoded_data)

            # optionally hide on Windows
            if platform.system() == 'Windows':
                try:
                    os.system(f'attrib +h "{self.license_file}"')
                except Exception:
                    pass
            return True
        except Exception:
            return False

    def _read_from_file(self) -> dict | None:
        """Čita podatke licence iz datoteke (ako postoji)."""
        if not os.path.exists(self.license_file):
            return None
        try:
            with open(self.license_file, 'r', encoding='utf-8') as f:
                encoded_data = f.read()
            decoded_data = base64.b64decode(encoded_data.encode()).decode()
            return json.loads(decoded_data)
        except Exception:
            try:
                if os.path.exists(self.license_file):
                    os.remove(self.license_file)
            except Exception:
                pass
            return None

    def reset_license(self) -> bool:
        """Resetuje licencu - briše sve postojeće podatke."""
        try:
            # Briši iz registra
            if winreg and platform.system() == 'Windows':
                try:
                    winreg.DeleteKey(winreg.HKEY_CURRENT_USER, self.registry_key)
                except Exception:
                    pass
            
            # Briši datoteku
            if os.path.exists(self.license_file):
                os.remove(self.license_file)
            
            return True
        except Exception as e:
            print(f"Greška pri resetovanju licence: {e}")
            return False

    def initialize_trial(self) -> ValidationResult:
        """Inicijalizira probno razdoblje i sprema podatke."""
        hardware_id = self.get_hardware_id()
        current_time = datetime.now()
        expiry_time = current_time + timedelta(days=self.trial_days)

        license_data = {
            'hardware_id': hardware_id,
            'start_date': current_time.isoformat(),
            'expiry_date': expiry_time.isoformat(),
            'checksum': hashlib.sha256(f"{hardware_id}{current_time.isoformat()}".encode()).hexdigest()
        }

        registry_success = self._write_to_registry('license_data',
            base64.b64encode(json.dumps(license_data).encode()).decode())
        file_success = self._write_to_file(license_data)

        if registry_success or file_success:
            return ValidationResult(
                status=LicenseStatus.VALID,
                days_remaining=self.trial_days,
                message=f'Probno razdoblje aktivirano je na {self.trial_days} dana',
                hardware_id=hardware_id
            )
        else:
            return ValidationResult(
                status=LicenseStatus.INVALID,
                message='Neuspješna inicijalizacija probnog razdoblja',
                hardware_id=hardware_id
            )

    def validate_license(self) -> ValidationResult:
        """Validira licencu: prvo registry (ako postoji), pa file fallback."""
        hardware_id = self.get_hardware_id()
        registry_data = self._read_from_registry('license_data')

        if registry_data:
            try:
                license_data = json.loads(base64.b64decode(registry_data.encode()).decode())
            except Exception:
                license_data = None
        else:
            license_data = None

        if not license_data:
            license_data = self._read_from_file()

        if not license_data or not isinstance(license_data, dict):
            return ValidationResult(
                status=LicenseStatus.FIRST_RUN,
                message='Dobrodošli! Ovo je vaše prvo pokretanje',
                hardware_id=hardware_id
            )

        required_fields = ['expiry_date', 'start_date', 'hardware_id']
        if not all(field in license_data for field in required_fields):
            return ValidationResult(
                status=LicenseStatus.FIRST_RUN,
                message='Podaci licence su oštećeni - ponovna inicijalizacija',
                hardware_id=hardware_id
            )

        try:
            expiry_date = datetime.fromisoformat(license_data['expiry_date'])
            current_date = datetime.now()

            # hardware id mismatch => possible tamper
            if license_data.get('hardware_id') != hardware_id:
                return ValidationResult(
                    status=LicenseStatus.TAMPERED,
                    message='Hardverski ID se ne poklapa',
                    hardware_id=hardware_id
                )

            if current_date > expiry_date:
                return ValidationResult(
                    status=LicenseStatus.EXPIRED,
                    days_remaining=0,
                    message='Probno razdoblje je isteklo',
                    hardware_id=hardware_id
                )

            days_remaining = (expiry_date - current_date).days

            return ValidationResult(
                status=LicenseStatus.VALID,
                days_remaining=days_remaining,
                message=f'Probno razdoblje vrijedi - preostalo je {days_remaining} dana',
                hardware_id=hardware_id
            )
        except Exception as e:
            return ValidationResult(
                status=LicenseStatus.FIRST_RUN,
                message='Pogreška pri čitanju licence - ponovna inicijalizacija',
                hardware_id=hardware_id
            )

# ============================ License Extension History =============================
class LicenseExtensionHistory:
    """Upravljanje evidencijom produženja licence."""
    
    def __init__(self, history_file="license_extensions.json"):
        self.history_file = Path(history_file)
        self.history_data = self._load_history()
    
    def _load_history(self) -> dict:
        """Učitava postojeću evidenciju produženja."""
        try:
            if self.history_file.exists():
                with open(self.history_file, 'r', encoding='utf-8') as f:
                    return json.load(f)
        except Exception as e:
            print(f"Greška pri učitavanju evidencije: {e}")
        return {"extensions": []}
    
    def _save_history(self):
        """Sprema evidenciju u datoteku."""
        try:
            with open(self.history_file, 'w', encoding='utf-8') as f:
                json.dump(self.history_data, f, indent=2, ensure_ascii=False)
            return True
        except Exception as e:
            print(f"Greška pri spremanju evidencije: {e}")
            return False
    
    def record_extension(self, hardware_id: str, nickname: str, extension_days: int, 
                        extended_by: str = "admin", extension_key: str = None):
        """Evidentira produženje licence."""
        extension_record = {
            "timestamp": datetime.now().isoformat(),
            "hardware_id": hardware_id,
            "nickname": nickname,
            "extension_days": extension_days,
            "extended_by": extended_by,
            "extension_key": extension_key[:20] + "..." if extension_key else None,
            "original_expiry": None,
            "new_expiry": None
        }
        
        # Dohvati trenutne podatke licence za popunjavanje datuma
        tlm = TrialLicenseManager(trial_days=TRIAL_DAYS)
        current_data = tlm._read_from_file()
        if not current_data:
            registry_data = tlm._read_from_registry('license_data')
            if registry_data:
                try:
                    current_data = json.loads(base64.b64decode(registry_data.encode()).decode())
                except Exception:
                    current_data = None
        
        if current_data:
            extension_record["original_expiry"] = current_data.get('expiry_date')
            # Izračunaj novi datum isteka
            try:
                current_expiry = datetime.fromisoformat(current_data['expiry_date'])
                new_expiry = current_expiry + timedelta(days=extension_days)
                extension_record["new_expiry"] = new_expiry.isoformat()
            except Exception:
                pass
        
        # Dodaj u evidenciju
        self.history_data["extensions"].append(extension_record)
        
        # Održavaj maksimalno 1000 zapisa (opcionalno)
        if len(self.history_data["extensions"]) > 1000:
            self.history_data["extensions"] = self.history_data["extensions"][-1000:]
        
        return self._save_history()
    
    def get_extension_history(self, hardware_id: str = None) -> list:
        """Dohvaća evidenciju produženja (opcionalno filtrirano po hardware_id)."""
        extensions = self.history_data.get("extensions", [])
        
        if hardware_id:
            return [ext for ext in extensions if ext.get("hardware_id") == hardware_id]
        
        return extensions
    
    def get_user_extensions(self, nickname: str) -> list:
        """Dohvaća sva produženja za određenog korisnika."""
        return [ext for ext in self.history_data.get("extensions", []) 
                if ext.get("nickname") == nickname]
    
    def export_history_to_csv(self, filename: str = "license_extensions_export.csv"):
        """Izvozi evidenciju u CSV format."""
        try:
            import csv
            
            with open(filename, 'w', newline='', encoding='utf-8') as csvfile:
                fieldnames = ['timestamp', 'nickname', 'hardware_id', 'extension_days', 
                             'extended_by', 'original_expiry', 'new_expiry']
                writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
                
                writer.writeheader()
                for ext in self.history_data.get("extensions", []):
                    row = {field: ext.get(field, '') for field in fieldnames}
                    writer.writerow(row)
            
            return True
        except Exception as e:
            print(f"Greška pri exportu CSV: {e}")
            return False

# Globalna instanca za evidenciju
extension_history = LicenseExtensionHistory()

# ============================ License Extension System =============================
class LicenseExtensionManager:
    """Upravljanje produženjem licence putem ključeva."""
    
    def __init__(self, pepper=None):
        self.pepper = pepper or "proxy_tools_extension_2025"
        self.history = LicenseExtensionHistory()
    
    def generate_extension_key(self, hardware_id: str, extension_days: int, secret_key: str) -> str:
        """Generira ključ za produženje licence (samo admin)."""
        # Osnovni podaci - koristi isti format za encoding
        timestamp = int(datetime.now().timestamp())
        data = f"{hardware_id}:{extension_days}:{timestamp}"
        
        # HMAC potpis - koristi isti način kodiranja
        signature = hmac.new(
            (secret_key + self.pepper).encode('utf-8'),
            data.encode('utf-8'),
            hashlib.sha256
        ).hexdigest()[:16]
        
        # Kombiniraj podatke i potpis
        combined = f"{data}:{signature}"
        
        # Base64 kodiranje - koristi URL-safe verziju i ukloni padding
        encoded = base64.urlsafe_b64encode(combined.encode('utf-8')).decode('utf-8').rstrip('=')
        
        return encoded
    
    def validate_extension_key(self, key: str, secret_key: str) -> dict:
        """Validira ključ za produženje (na korisničkom računalu)."""
        try:
            # Očisti ključ - ukloni sve razmake
            key = key.strip()
            
            # Dodaj padding ako je potrebno za base64
            padding_needed = len(key) % 4
            if padding_needed:
                key += '=' * (4 - padding_needed)
            
            # Base64 dekodiranje - koristi URL-safe
            decoded_bytes = base64.urlsafe_b64decode(key.encode('utf-8'))
            decoded = decoded_bytes.decode('utf-8')
            
            parts = decoded.split(':')
            
            if len(parts) != 4:
                return {"valid": False, "error": f"Neispravan format ključa. Očekivano 4 dijela, dobiveno {len(parts)}"}
            
            hardware_id, extension_days_str, timestamp, signature = parts
            
            # Provjeri potpis - koristi ISTI način kodiranja kao pri generiranju
            data_to_verify = f"{hardware_id}:{extension_days_str}:{timestamp}"
            expected_signature = hmac.new(
                (secret_key + self.pepper).encode('utf-8'),
                data_to_verify.encode('utf-8'),
                hashlib.sha256
            ).hexdigest()[:16]
            
            # Debug informacije (možeš ukloniti kasnije)
            print(f"DEBUG: Data to verify: {data_to_verify}")
            print(f"DEBUG: Expected signature: {expected_signature}")
            print(f"DEBUG: Actual signature: {signature}")
            
            if not hmac.compare_digest(signature, expected_signature):
                return {"valid": False, "error": "Neispravan potpis ključa"}
            
            # Provjeri starost ključa (max 30 dana)
            key_age = datetime.now() - datetime.fromtimestamp(int(timestamp))
            if key_age.days > 30:
                return {"valid": False, "error": "Ključ je istekao (previše star)"}
            
            extension_days = int(extension_days_str)
            
            return {
                "valid": True,
                "hardware_id": hardware_id,
                "extension_days": extension_days,
                "created_date": datetime.fromtimestamp(int(timestamp))
            }
            
        except Exception as e:
            return {"valid": False, "error": f"Greška pri dekodiranju: {str(e)}"}
    
    def extend_license(self, extension_key: str, secret_key: str, nickname: str = "Korisnik") -> dict:
        """Produži licencu koristeći validan ključ i evidentiraj produženje."""
        # Validiraj ključ
        validation_result = self.validate_extension_key(extension_key, secret_key)
        
        if not validation_result["valid"]:
            return {
                "success": False,
                "message": f"Neispravan ključ: {validation_result['error']}"
            }
        
        # Dohvati trenutni hardverski ID
        tlm = TrialLicenseManager(trial_days=TRIAL_DAYS)
        current_hardware_id = tlm.get_hardware_id()
        
        # Provjeri odgovara li hardware ID
        if validation_result["hardware_id"] != current_hardware_id:
            return {
                "success": False, 
                "message": f"Ključ nije za ovaj uređaj! Očekivano: {current_hardware_id}, Dobiveno: {validation_result['hardware_id']}"
            }
        
        # Pročitaj postojeću licencu
        license_data = tlm._read_from_file()
        if not license_data:
            registry_data = tlm._read_from_registry('license_data')
            if registry_data:
                try:
                    license_data = json.loads(base64.b64decode(registry_data.encode()).decode())
                except Exception:
                    license_data = None
        
        original_expiry = None
        if license_data:
            original_expiry = license_data.get('expiry_date')
        
        # Ako nema postojeće licence, kreiraj novu
        if not license_data:
            current_time = datetime.now()
            expiry_time = current_time + timedelta(days=validation_result["extension_days"])
            
            license_data = {
                'hardware_id': current_hardware_id,
                'start_date': current_time.isoformat(),
                'expiry_date': expiry_time.isoformat(),
                'checksum': hashlib.sha256(f"{current_hardware_id}{current_time.isoformat()}".encode()).hexdigest(),
                'extended': True,
                'extension_days': validation_result["extension_days"]
            }
        else:
            # Produži postojeću licencu
            try:
                current_expiry = datetime.fromisoformat(license_data['expiry_date'])
                new_expiry = current_expiry + timedelta(days=validation_result["extension_days"])
                
                license_data['expiry_date'] = new_expiry.isoformat()
                license_data['extended'] = True
                license_data['extension_days'] = validation_result["extension_days"]
                license_data['original_expiry'] = current_expiry.isoformat()
                
            except Exception as e:
                return {
                    "success": False,
                    "message": f"Greška pri produženju postojeće licence: {str(e)}"
                }
        
        # Spremi ažuriranu licencu
        file_success = tlm._write_to_file(license_data)
        registry_success = tlm._write_to_registry('license_data',
            base64.b64encode(json.dumps(license_data).encode()).decode())
        
        if file_success or registry_success:
            # Evidentiraj produženje
            self.history.record_extension(
                hardware_id=current_hardware_id,
                nickname=nickname,
                extension_days=validation_result["extension_days"],
                extended_by="user",  # ili "admin" ako se radi preko admin panela
                extension_key=extension_key
            )
            
            return {
                "success": True,
                "message": f"✅ Licenca uspješno produžena za {validation_result['extension_days']} dana!",
                "days_added": validation_result["extension_days"],
                "hardware_id": current_hardware_id
            }
        else:
            return {
                "success": False,
                "message": "❌ Greška pri spremanju produžene licence"
            }

# ============================ Admin Key Generator =============================
class AdminKeyGenerator:
    """Zasebna klasa za generiranje ključeva na admin računalu."""
    
    def __init__(self, secret_key: str):
        self.secret_key = secret_key
        self.extension_manager = LicenseExtensionManager()
        self.history = LicenseExtensionHistory()
    
    def generate_key_for_user(self, hardware_id: str, days: int, nickname: str = "Korisnik") -> str:
        """Generira ključ za određenog korisnika i evidentira ga."""
        key = self.extension_manager.generate_extension_key(hardware_id, days, self.secret_key)
        
        # Evidentiraj generiranje ključa (bez produženja jer korisnik još nije primijenio ključ)
        self.history.record_extension(
            hardware_id=hardware_id,
            nickname=nickname,
            extension_days=days,
            extended_by="admin",
            extension_key=key
        )
        
        return key
    
    def generate_multiple_keys(self, hardware_ids: list, days: int, nickname: str = "Korisnik") -> dict:
        """Generira ključeve za više korisnika."""
        results = {}
        for hw_id in hardware_ids:
            results[hw_id] = self.generate_key_for_user(hw_id, days, nickname)
        return results

# Wrapper funkcije za GUI
def produzi_licencu(extension_key: str, nickname: str = "Korisnik") -> dict:
    """GUI wrapper za produženje licence (na korisničkom računalu)."""
    # SECRET_KEY mora biti isti i na admin i na korisničkom računalu!
    SECRET_KEY = "proxy_tools_secret_2025_v1"  # PROMIJENI OVO U PRODUKCIJI!
    
    extension_manager = LicenseExtensionManager()
    return extension_manager.extend_license(extension_key, SECRET_KEY, nickname)

def generiraj_kljuc_za_korisnika(hardware_id: str, days: int, nickname: str = "Korisnik") -> str:
    """GUI wrapper za generiranje ključa (samo na admin računalu)."""
    # ISTI SECRET_KEY mora biti na admin računalu!
    SECRET_KEY = "proxy_tools_secret_2025_v1"  # PROMIJENI OVO U PRODUKCIJI!
    
    admin_generator = AdminKeyGenerator(SECRET_KEY)
    return admin_generator.generate_key_for_user(hardware_id, days, nickname)

# Wrapper koji GUI očekuje (kompatibilno s prethodnim kodom)
def provjeri_licencu(pepper=None):
    """
    Vraća: valid (bool), poruka (str), days_remaining (int), info (dict)
    Info sadrži activation_date, expiry_date (ako dostupno), hardware_id, status, days_remaining
    """
    tlm = TrialLicenseManager(trial_days=TRIAL_DAYS, pepper=pepper)
    res = tlm.validate_license()

    info = {
        "hardware_id": res.hardware_id,
        "status": res.status.value,
        "days_remaining": res.days_remaining,
        "activation_date": None,
        "expiry_date": None
    }

    # pokušaj dohvatiti sirovi zapis za detalje (file ili registry)
    raw = tlm._read_from_file()
    if not raw:
        reg_raw = tlm._read_from_registry('license_data')
        if reg_raw:
            try:
                raw = json.loads(base64.b64decode(reg_raw.encode()).decode())
            except Exception:
                raw = None
    if raw and isinstance(raw, dict):
        info["activation_date"] = raw.get("start_date")
        info["expiry_date"] = raw.get("expiry_date")

    if res.status == LicenseStatus.VALID:
        return True, res.message, res.days_remaining, info
    elif res.status == LicenseStatus.FIRST_RUN:
        return False, res.message, res.days_remaining, info
    elif res.status == LicenseStatus.EXPIRED:
        return False, res.message, res.days_remaining, info
    elif res.status == LicenseStatus.TAMPERED:
        return False, res.message, res.days_remaining, info
    else:
        return False, res.message, res.days_remaining, info

# =================== Proxy baze + spremište =================================
class BazeProxy:
    HTTP = [
        "https://raw.githubusercontent.com/proxy4parsing/proxy-list/main/http.txt",
        "https://raw.githubusercontent.com/TheSpeedX/SOCKS-List/master/http.txt",
        "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=9000&country=all&ssl=all&anonymity=all",
        "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
    ]
    SOCKS4 = [
        "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks4.txt",
        "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks4.txt",
    ]
    SOCKS5 = [
        "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt",
        "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt",
    ]

class ProxyStore:
    http_proxy = []
    socks4_proxy = []
    socks5_proxy = []
    sortirani_http_proxy = []
    sortirani_socks4_proxy = []
    sortirani_socks5_proxy = []

# =================== Network helpers (async) =================================
semafor = asyncio.Semaphore(GLOBAL_SEMAPHORE_LIMIT)

def get_user_agent():
    try:
        if _HAS_FAKE_UA:
            return UserAgent().random
    except Exception:
        pass
    
    fallbacks = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36"
    ]
    import random
    return random.choice(fallbacks)

async def preuzmi_proxy(session, url, tip_proxy, logger, progress_callback=None, retries=2):
    headers = {"user-agent": get_user_agent()}
    attempt = 0
    while attempt <= retries:
        try:
            async with semafor:
                async with session.get(url=url, headers=headers, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    if resp.status != 200:
                        # Ne prikazuj detaljne greške za svaki URL
                        return
                    tekst = await resp.text(errors="ignore")
                    proxyji = re.findall(UZORAK, tekst)
                    if proxyji:
                        if tip_proxy == "http":
                            ProxyStore.http_proxy.extend(proxyji)
                        elif tip_proxy == "socks4":
                            ProxyStore.socks4_proxy.extend(proxyji)
                        elif tip_proxy == "socks5":
                            ProxyStore.socks5_proxy.extend(proxyji)
                    # Ne prikazuj poruku za svaki pojedinačni URL
                    return len(proxyji)  # Vrati broj proxyja
        except asyncio.TimeoutError:
            pass  # Ne prikazuj timeout poruke
        except Exception:
            pass  # Ne prikazuj ostale greške
        attempt += 1
        await asyncio.sleep(1)
    return 0  # Vrati 0 ako nije uspjelo

async def sakupljanje_podataka(logger, progress_callback=None):
    timeout = aiohttp.ClientTimeout(total=15)
    connector = aiohttp.TCPConnector(ssl=False, limit=30)
    async with aiohttp.ClientSession(timeout=timeout, connector=connector) as session:
        zadaci = []
        urls = BazeProxy.HTTP + BazeProxy.SOCKS4 + BazeProxy.SOCKS5
        total_urls = len(urls)
        
        # Kreiraj zadatke za sve URL-ove
        for url in BazeProxy.HTTP:
            zadaci.append(asyncio.create_task(preuzmi_proxy(session, url, "http", logger)))
        for url in BazeProxy.SOCKS4:
            zadaci.append(asyncio.create_task(preuzmi_proxy(session, url, "socks4", logger)))
        for url in BazeProxy.SOCKS5:
            zadaci.append(asyncio.create_task(preuzmi_proxy(session, url, "socks5", logger)))
        
        if zadaci:
            await logger("🔄 Sakupljanje proxy lista u toku...")
            
            # Prati napredak preuzimanja
            completed = 0
            for fut in asyncio.as_completed(zadaci):
                result = await fut
                completed += 1
                if progress_callback:
                    try:
                        progress_callback(completed, total_urls, "Preuzimanje")
                    except Exception:
                        pass
            
            await logger("✅ Sakupljanje proxy lista završeno")

def sortiraj_proxy():
    ProxyStore.sortirani_http_proxy = sorted(set(ProxyStore.http_proxy))
    ProxyStore.sortirani_socks4_proxy = sorted(set(ProxyStore.socks4_proxy))
    ProxyStore.sortirani_socks5_proxy = sorted(set(ProxyStore.socks5_proxy))

def ispisi_broj_proxyja(logger_sync):
    ukupno = len(ProxyStore.sortirani_http_proxy) + len(ProxyStore.sortirani_socks4_proxy) + len(ProxyStore.sortirani_socks5_proxy)
    logger_sync(f"📊 Sakupljeno proxyja: HTTP: {len(ProxyStore.sortirani_http_proxy)} | SOCKS4: {len(ProxyStore.sortirani_socks4_proxy)} | SOCKS5: {len(ProxyStore.sortirani_socks5_proxy)} | Ukupno: {ukupno}")

async def provjeri_proxy(proxy, tip_proxy):
    test_url = "http://httpbin.org/ip"
    try:
        async with semafor:
            if tip_proxy == "http":
                connector = aiohttp_socks.ProxyConnector.from_url(f"http://{proxy}")
                timeout = aiohttp.ClientTimeout(total=6)
                async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
                    async with session.get(test_url) as resp:
                        if resp.status == 200:
                            return proxy
            elif tip_proxy in ("socks4", "socks5"):
                proto = "socks4" if tip_proxy == "socks4" else "socks5"
                proxy_url = f"{proto}://{proxy}"
                connector = aiohttp_socks.ProxyConnector.from_url(proxy_url)
                timeout = aiohttp.ClientTimeout(total=6)
                async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
                    async with session.get(test_url) as resp:
                        if resp.status == 200:
                            return proxy
    except Exception:
        return None
    return None

async def provjeri_sve_proxy(proxyji, tip_proxy, logger, progress_callback=None):
    zadaci = [provjeri_proxy(p, tip_proxy) for p in proxyji]
    rezultati = []
    total = len(zadaci)
    if total == 0:
        await logger(f"⚠️ Nema {tip_proxy} proxyja za provjeru.")
        return rezultati
    
    await logger(f"🔍 Provjera {tip_proxy.upper()} proxyja ({total})...")
    
    i = 0
    working_count = 0
    for fut in asyncio.as_completed(zadaci):
        res = await fut
        i += 1
        if res:
            rezultati.append(res)
            working_count += 1
        
        if progress_callback:
            try:
                # Pošalji progres sa tipom proxyja i brojem radnih proxyja
                progress_callback(i, total, f"{tip_proxy.upper()} ({working_count})")
            except Exception:
                pass
    
    success_rate = (working_count / total * 100) if total > 0 else 0
    await logger(f"✅ {tip_proxy.upper()}: {working_count}/{total} uspješnih ({success_rate:.1f}%)")
    return rezultati

def spremi_proxy(proxyji, naziv_datoteke):
    try:
        put = OUTPUT_DIR / naziv_datoteke
        with open(put, "w", encoding="utf-8") as f:
            for p in proxyji:
                f.write(f"{p}\n")
    except Exception as e:
        logging.error(f"Ne mogu spremiti {naziv_datoteke}: {e}")

def posalji_fajlove_na_telegram_interaktivno(fajlovi, token, chat_id, logger_sync, gui_after=None):
    if not token or not chat_id:
        logger_sync("[WARN] Telegram token ili chat ID nisu postavljeni. Slanje preskočeno.")
        return
    def ask_and_send():
        odgovor = messagebox.askyesno("Posalji na Telegram", "Želiš li poslati provjerene fajlovi na Telegram?")
        if not odgovor:
            logger_sync("[INFO] Slanje na Telegram preskočeno od strane korisnika.")
            return
        if not _HAS_TELEBOT or telebot is None:
            logger_sync("[ERR] telebot modul nije dostupan.")
            return
        try:
            bot = telebot.TeleBot(token)
            for fajl in fajlovi:
                put = OUTPUT_DIR / fajl
                if put.exists():
                    with open(put, "rb") as f:
                        bot.send_document(chat_id, f)
                        logger_sync(f"[OK] Poslan fajl: {put}")
                else:
                    logger_sync(f"[ERR] Fajl ne postoji: {put}")
        except Exception as e:
            logger_sync(f"[ERR] Greška pri slanju Telegramom: {e}")

    if gui_after:
        gui_after(0, ask_and_send)
    else:
        ask_and_send()

# =================== Glavni async proces koji GUI može pozvati =================
async def glavni_async(logger_async, logger_sync, progress_callback, config_tokens):
    pocetak_vremena = time.time()
    
    # Resetuj proxy store
    ProxyStore.http_proxy.clear()
    ProxyStore.socks4_proxy.clear()
    ProxyStore.socks5_proxy.clear()
    
    # Faza 1: Sakupljanje proxy lista sa progress barom
    await logger_async("🚀 Početak sakupljanja proxy lista...")
    await sakupljanje_podataka(logger_async, progress_callback)
    
    # Sortiraj i spremi neprovjerene proxyje
    sortiraj_proxy()
    spremi_proxy(ProxyStore.sortirani_http_proxy, "HTTP @Frenky.txt")
    spremi_proxy(ProxyStore.sortirani_socks4_proxy, "SOCKS4 @Frenky.txt")
    spremi_proxy(ProxyStore.sortirani_socks5_proxy, "SOCKS5 @Frenky.txt")
    ispisi_broj_proxyja(logger_sync)
    
    # Faza 2: Provjera proxyja sa progress barom
    await logger_async("🔍 Početak provjere proxyja...")
    
    # Pokreni provjeru za sve tipove proxyja
    provjereni_http = await provjeri_sve_proxy(ProxyStore.sortirani_http_proxy, "http", logger_async, progress_callback)
    provjereni_socks4 = await provjeri_sve_proxy(ProxyStore.sortirani_socks4_proxy, "socks4", logger_async, progress_callback)
    provjereni_socks5 = await provjeri_sve_proxy(ProxyStore.sortirani_socks5_proxy, "socks5", logger_async, progress_callback)
    
    # Spremi provjerene proxyje
    spremi_proxy(provjereni_http, "HTTP @Frenky_checked.txt")
    spremi_proxy(provjereni_socks4, "SOCKS4 @Frenky_checked.txt")
    spremi_proxy(provjereni_socks5, "SOCKS5 @Frenky_checked.txt")
    
    # Finalni rezime
    ukupno_vrijeme = time.time() - pocetak_vremena
    ukupno_provjereno = len(provjereni_http) + len(provjereni_socks4) + len(provjereni_socks5)
    
    await logger_async(f"🎉 Provjera završena!")
    await logger_async(f"⏱️ Vrijeme: {ukupno_vrijeme:.2f}s")
    await logger_async(f"📈 Rezultati: HTTP: {len(provjereni_http)} | SOCKS4: {len(provjereni_socks4)} | SOCKS5: {len(provjereni_socks5)} | Ukupno: {ukupno_provjereno}")

    # Telegram slanje (ako je konfigurirano)
    token = config_tokens.get("TOKEN")
    chat_id = config_tokens.get("CHAT_ID")
    if token and chat_id:
        await logger_async("📩 Priprema za slanje na Telegram...")
        fajlovi_za_slanje = ["HTTP @Frenky_checked.txt", "SOCKS4 @Frenky_checked.txt", "SOCKS5 @Frenky_checked.txt"]
        # Ovo će pokrenuti GUI dialog kasnije
        def trigger_telegram_send():
            posalji_fajlove_na_telegram_interaktivno(
                fajlovi_za_slanje, 
                token, 
                chat_id, 
                logger_sync,
                gui_after=None  # Ili self.after ako želiš GUI thread
            )
        
        # Pokreni slanje (možeš koristiti threading ako želiš neblokirajuće)
        import threading
        telegram_thread = threading.Thread(target=trigger_telegram_send, daemon=True)
        telegram_thread.start()
        
    else:
        await logger_async("ℹ️ Telegram nije konfiguriran. Preskačem slanje.")
# ============================ GUI App =======================================
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

class ProxyApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("PODVARAK EDITION 2025 - Proxy & License Manager")
        self.geometry("1200x800")  # Povećana veličina za bolji raspored
        self.protocol("WM_DELETE_WINDOW", self.on_close)

        # Queue za komunikaciju iz worker threada u GUI
        self.gui_queue = Queue()

        # Lijevi sidebar - reorganiziran za bolji raspored
        self.sidebar = ctk.CTkFrame(self, width=220)
        self.sidebar.pack(side="left", fill="y", padx=10, pady=10)

        self.main_frame = ctk.CTkFrame(self)
        self.main_frame.pack(side="right", expand=True, fill="both", padx=10, pady=10)

        # Naslov u sidebaru
        ctk.CTkLabel(self.sidebar, text="🌐 Proxy Manager", font=("Arial", 16, "bold")).pack(pady=(10, 20))
        
        # Glavne funkcionalnosti - grupisane
        ctk.CTkLabel(self.sidebar, text="Osnovne opcije:", font=("Arial", 12, "bold")).pack(pady=(0, 5), anchor="w")
        self.btn_proxy = ctk.CTkButton(self.sidebar, text="🚀 Proxy provjera", command=self.show_proxy_tab, height=35)
        self.btn_proxy.pack(pady=5, fill="x")
        
        self.btn_telegram = ctk.CTkButton(self.sidebar, text="📩 Telegram", command=self.show_telegram_tab, height=35)
        self.btn_telegram.pack(pady=5, fill="x")

        # License management - grupisano
        ctk.CTkLabel(self.sidebar, text="Upravljanje licencom:", font=("Arial", 12, "bold")).pack(pady=(15, 5), anchor="w")
        self.btn_license = ctk.CTkButton(self.sidebar, text="🧾 Licenca", command=self.show_license_tab, height=35)
        self.btn_license.pack(pady=5, fill="x")
        
        self.btn_extension = ctk.CTkButton(self.sidebar, text="🔑 Produženje", command=self.show_extension_tab, height=35)
        self.btn_extension.pack(pady=5, fill="x")
        
        self.btn_admin = ctk.CTkButton(self.sidebar, text="⚙️ Admin Panel", command=self.show_admin_tab, height=35, fg_color="orange")
        self.btn_admin.pack(pady=5, fill="x")

        # Exit button na dnu
        self.btn_exit = ctk.CTkButton(self.sidebar, text="❌ Zatvori", fg_color="red", command=self.on_close, height=35)
        self.btn_exit.pack(pady=(30, 10), fill="x")

        # status bar bottom
        self.status_bar = ctk.CTkLabel(self, text="Status: spreman", anchor="w")
        self.status_bar.pack(side="bottom", fill="x", padx=10, pady=(0,8))

        # default tab
        self.show_proxy_tab()  # Proxy kao default tab

        # periodično čitanje queue
        self.after(200, self.process_queue)

        # spremi ref na worker thread ako postoji
        self.worker_thread = None

    # ---------- helper for queue/log ----------
    def log_sync(self, text):
        self.gui_queue.put(("log", text))

    async def log_async(self, text):
        loop = asyncio.get_event_loop()
        loop.call_soon_threadsafe(self.gui_queue.put, ("log", text))

    def process_queue(self):
        try:
            while True:
                typ, msg = self.gui_queue.get_nowait()
                if typ == "log":
                    self.append_log(msg)
        except Empty:
            pass
        self.after(200, self.process_queue)

    # ---------- UI tabs ----------
    def clear_main(self):
        for w in self.main_frame.winfo_children():
            w.destroy()

    def show_license_tab(self):
        self.clear_main()
        ctk.CTkLabel(self.main_frame, text="🧾 Informacije o licenci", font=("Arial", 20, "bold")).pack(pady=10)
        info = self.get_license_info_text()
        self.license_text = ctk.CTkLabel(self.main_frame, text=info, justify="left")
        self.license_text.pack(pady=10, padx=10, anchor="w")
        
        # Frame za dugmice
        button_frame = ctk.CTkFrame(self.main_frame)
        button_frame.pack(pady=10)
        
        ctk.CTkButton(button_frame, text="🔄 Osvježi licencu", command=self.refresh_license).pack(side="left", padx=5)
        ctk.CTkButton(button_frame, text="ℹ️ Informacije", command=self.show_license_info).pack(side="left", padx=5)
        
        ctk.CTkLabel(self.main_frame, text="Napomena: Trial automatski kreiran ako nema licence (hidden file ili registry).", font=("Arial", 11)).pack(pady=4)

    def show_license_info(self):
        """Prikaži detaljne informacije o licenci"""
        valid, poruka, days, info = provjeri_licencu()
        tlm = TrialLicenseManager(trial_days=TRIAL_DAYS)
        hardware_id = tlm.get_hardware_id()
        
        info_text = f"""
Detaljne informacije o licenci:

📋 Status: {'✅ AKTIVNA' if valid else '❌ NEAKTIVNA'}
📅 Preostalo dana: {days}
🔐 Hardverski ID: {hardware_id}
📝 Poruka: {poruka}

📊 Dodatne informacije:
• Datum aktivacije: {info.get('activation_date', 'N/A')}
• Datum isteka: {info.get('expiry_date', 'N/A')}
• Status kod: {info.get('status', 'N/A')}

💡 Napomena: Za produženje licence koristite tab "Produženje"
        """
        
        messagebox.showinfo("Detalji licence", info_text)

    def get_license_info_text(self):
        # Zgrabi info iz provjeri_licencu wrappera
        valid, poruka, days, info = provjeri_licencu()
        status_icon = "✅" if valid else "❌"
        parts = [
            f"{status_icon} Status: {info.get('status')}",
            f"🔐 Hardverski ID: {info.get('hardware_id')[:8]}..." if info.get('hardware_id') else "Hardverski ID: N/A",
            f"📅 Preostalo dana: {info.get('days_remaining')}",
            f"📝 Poruka: {poruka}"
        ]
        return "\n".join(parts)

    def refresh_license(self):
        valid, poruka, days, info = provjeri_licencu()
        self.license_text.configure(text=self.get_license_info_text())
        if valid:
            messagebox.showinfo("Licenca", f"{poruka} — Preostalo dana: {days}")
        else:
            # ako FIRST_RUN ili invalid => ponudimo inicijalizaciju
            if poruka and "prvo" in poruka.lower():
                resp = messagebox.askyesno("Probni period", "Ne postoji aktivna licenca. Želiš li aktivirati probni period?")
                if resp:
                    tlm = TrialLicenseManager(trial_days=TRIAL_DAYS)
                    init_res = tlm.initialize_trial()
                    if init_res.status == LicenseStatus.VALID:
                        messagebox.showinfo("Uspjeh", f"Probni period aktiviran: {init_res.days_remaining} dana")
                    else:
                        messagebox.showerror("Greška", init_res.message)
            else:
                messagebox.showerror("Licenca", f"{poruka} — Preostalo dana: {days}")

    def show_telegram_tab(self):
        self.clear_main()
        ctk.CTkLabel(self.main_frame, text="📩 Telegram konfiguracija", font=("Arial", 20, "bold")).pack(pady=10)
        ctk.CTkLabel(self.main_frame, text="Unesi ili promijeni token i chat ID.").pack(pady=5)

        cfg = configparser.ConfigParser()
        token_val = ""
        chat_val = ""
        if os.path.exists("config.ini"):
            cfg.read("config.ini")
            if "TELEGRAM" in cfg:
                token_val = cfg["TELEGRAM"].get("TOKEN", "")
                chat_val = cfg["TELEGRAM"].get("CHAT_ID", "")

        # Frame za unos podataka
        input_frame = ctk.CTkFrame(self.main_frame)
        input_frame.pack(pady=20, padx=50, fill="x")
        
        ctk.CTkLabel(input_frame, text="Bot Token:").pack(pady=(10, 5), anchor="w")
        self.token_entry = ctk.CTkEntry(input_frame, placeholder_text="Unesi Telegram bot token...")
        self.token_entry.pack(pady=5, fill="x", padx=10)
        self.token_entry.insert(0, token_val)
        
        ctk.CTkLabel(input_frame, text="Chat ID:").pack(pady=(10, 5), anchor="w")
        self.chat_entry = ctk.CTkEntry(input_frame, placeholder_text="Unesi Chat ID...")
        self.chat_entry.pack(pady=5, fill="x", padx=10)
        self.chat_entry.insert(0, chat_val)
        
        # Frame za dugmice
        button_frame = ctk.CTkFrame(self.main_frame)
        button_frame.pack(pady=10)
        
        ctk.CTkButton(button_frame, text="💾 Spremi podatke", command=self.save_telegram).pack(side="left", padx=5)
        ctk.CTkButton(button_frame, text="🧹 Očisti polja", command=self.clear_telegram_fields).pack(side="left", padx=5)
        ctk.CTkButton(button_frame, text="ℹ️ Kako doći do podataka?", command=self.show_telegram_help).pack(side="left", padx=5)

    def clear_telegram_fields(self):
        self.token_entry.delete(0, "end")
        self.chat_entry.delete(0, "end")

    def show_telegram_help(self):
        help_text = """
Kako doći do Telegram podataka:

🤖 Bot Token:
1. Pošalji poruku @BotFather na Telegramu
2. Pošalji /newbot za kreiranje novog bota
3. Slijedi upute i dobiješ token

💬 Chat ID:
1. Pošalji poruku svom botu
2. Posjeti: https://api.telegram.org/bot<YOUR_BOT_TOKEN>/getUpdates
3. Nađi "chat":{"id":XXXXX} u JSON odgovoru

📁 Alternativno:
• Koristi @userinfobot da dobiješ svoj Chat ID
        """
        messagebox.showinfo("Telegram Help", help_text)

    def save_telegram(self):
        token = self.token_entry.get().strip()
        chat = self.chat_entry.get().strip()
        if not token or not chat:
            messagebox.showwarning("Upozorenje", "Popuni oba polja!")
            return
        cfg = configparser.ConfigParser()
        cfg["TELEGRAM"] = {"TOKEN": token, "CHAT_ID": chat}
        with open("config.ini", "w") as f:
            cfg.write(f)
        messagebox.showinfo("Telegram", "Podaci uspješno spremljeni!")
        self.log_sync("[INFO] Telegram podaci spremljeni.")

    def show_proxy_tab(self):
        self.clear_main()
        ctk.CTkLabel(self.main_frame, text="🌐 Proxy Checker", font=("Arial", 20, "bold")).pack(pady=10)
        ctk.CTkLabel(self.main_frame, text="Klikni za pokretanje sakupljanja i provjere proxyja.").pack(pady=5)

        # Frame za kontrolne dugmice
        control_frame = ctk.CTkFrame(self.main_frame)
        control_frame.pack(pady=10, padx=20, fill="x")
        
        self.start_button = ctk.CTkButton(control_frame, text="🚀 Pokreni provjeru", command=self.on_start, height=40)
        self.start_button.pack(side="left", padx=5, pady=10)
        
        self.clear_button = ctk.CTkButton(control_frame, text="🧹 Obriši log", command=lambda: self.log_box.delete("0.0", "end"))
        self.clear_button.pack(side="left", padx=5, pady=10)
        
        self.export_button = ctk.CTkButton(control_frame, text="📤 Export log", command=self.export_log)
        self.export_button.pack(side="left", padx=5, pady=10)

        # Progress bar za ukupni napredak
        self.progress_bar = ctk.CTkProgressBar(self.main_frame)
        self.progress_bar.pack(pady=10, padx=50, fill="x")
        self.progress_bar.set(0)

        # Status label za detalje
        self.progress_label = ctk.CTkLabel(self.main_frame, text="Spreman za pokretanje...", font=("Arial", 12))
        self.progress_label.pack(pady=5)

        # Status frame za horizontalni prikaz
        status_frame = ctk.CTkFrame(self.main_frame)
        status_frame.pack(pady=12, padx=20, fill="x")
        
        ctk.CTkLabel(status_frame, text="📊 Status:", font=("Arial", 12, "bold")).pack(anchor="w", padx=10, pady=5)
        
        # Horizontalni prikaz statusa
        self.status_container = ctk.CTkFrame(status_frame)
        self.status_container.pack(fill="x", padx=10, pady=5)
        
        self.status_labels = {
            'http': ctk.CTkLabel(self.status_container, text="HTTP: 0", width=100),
            'socks4': ctk.CTkLabel(self.status_container, text="SOCKS4: 0", width=100),
            'socks5': ctk.CTkLabel(self.status_container, text="SOCKS5: 0", width=100),
            'total': ctk.CTkLabel(self.status_container, text="Ukupno: 0", width=100)
        }
        
        # Postavi labele horizontalno
        for label in self.status_labels.values():
            label.pack(side="left", padx=10, pady=2)

        self.log_box = ctk.CTkTextbox(self.main_frame, width=800, height=400)
        self.log_box.pack(pady=12, padx=10, fill="both", expand=True)

    def export_log(self):
        """Export log sadržaja u datoteku"""
        try:
            filename = filedialog.asksaveasfilename(
                defaultextension=".txt",
                filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
                title="Spremi log kao..."
            )
            if filename:
                content = self.log_box.get("1.0", "end-1c")
                with open(filename, "w", encoding="utf-8") as f:
                    f.write(content)
                messagebox.showinfo("Uspjeh", f"Log uspješno spremljen u: {filename}")
        except Exception as e:
            messagebox.showerror("Greška", f"Ne mogu spremiti log: {e}")

    def show_extension_tab(self):
        """Prikaži tab za produženje licence (za korisnike)."""
        self.clear_main()
        ctk.CTkLabel(self.main_frame, text="🔑 Produženje Licence", font=("Arial", 20, "bold")).pack(pady=10)
        
        # Prikaz trenutnog stanja licence
        valid, poruka, days, info = provjeri_licencu()
        status_color = "green" if valid else "red"
        
        status_frame = ctk.CTkFrame(self.main_frame)
        status_frame.pack(pady=10, padx=20, fill="x")
        
        ctk.CTkLabel(status_frame, text="Trenutno stanje licence:", font=("Arial", 14, "bold")).pack(pady=5)
        ctk.CTkLabel(status_frame, text=f"Status: {'✅ AKTIVNA' if valid else '❌ NEAKTIVNA'}", 
                    text_color=status_color).pack(pady=2)
        ctk.CTkLabel(status_frame, text=f"Preostalo dana: {days}").pack(pady=2)
        ctk.CTkLabel(status_frame, text=f"Hardware ID: {info.get('hardware_id', 'N/A')}", 
                    font=("Arial", 10)).pack(pady=2)
        
        # Frame za unos ključa
        extension_frame = ctk.CTkFrame(self.main_frame)
        extension_frame.pack(pady=20, padx=20, fill="x")
        
        ctk.CTkLabel(extension_frame, text="Unesi ključ za produženje:", font=("Arial", 14)).pack(pady=10)
        
        self.extension_entry = ctk.CTkTextbox(extension_frame, height=80, width=500)
        self.extension_entry.pack(pady=10, padx=20, fill="x")
        
        button_frame = ctk.CTkFrame(extension_frame)
        button_frame.pack(pady=10)
        
        ctk.CTkButton(button_frame, text="✅ Produži licencu", command=self.apply_extension).pack(side="left", padx=5)
        ctk.CTkButton(button_frame, text="🧹 Očisti polje", command=lambda: self.extension_entry.delete("1.0", "end")).pack(side="left", padx=5)
        
        # Rezultat operacije
        self.result_label = ctk.CTkLabel(self.main_frame, text="", wraplength=600, justify="left")
        self.result_label.pack(pady=10)

    def show_admin_tab(self):
        """Prikaži admin panel za upravljanje licencama."""
        self.clear_main()
        
        # Kreiraj notebook za više tabova unutar admin panela
        admin_notebook = ctk.CTkTabview(self.main_frame)
        admin_notebook.pack(pady=10, padx=10, fill="both", expand=True)
        
        # Tab za generiranje ključeva
        keygen_tab = admin_notebook.add("🔑 Generiranje Ključeva")
        self.setup_keygen_tab(keygen_tab)
        
        # Tab za evidenciju produženja
        history_tab = admin_notebook.add("📊 Evidencija Produženja")
        self.setup_history_tab(history_tab)
        
        # Tab za resetovanje licence
        reset_tab = admin_notebook.add("🔄 Resetovanje Licence")
        self.setup_reset_tab(reset_tab)

    def setup_keygen_tab(self, parent):
        """Postavi tab za generiranje ključeva."""
        ctk.CTkLabel(parent, text="🔧 Generiranje Ključeva za Produženje", 
                    font=("Arial", 16, "bold")).pack(pady=10)
        
        # Hardware ID input
        hw_frame = ctk.CTkFrame(parent)
        hw_frame.pack(pady=5, fill="x", padx=10)
        
        ctk.CTkLabel(hw_frame, text="Hardware ID korisnika:").pack(side="left", padx=5)
        self.hardware_id_entry = ctk.CTkEntry(hw_frame, width=300, placeholder_text="Unesi hardware ID korisnika...")
        self.hardware_id_entry.pack(side="left", padx=5, fill="x", expand=True)
        
        # Nickname input
        nick_frame = ctk.CTkFrame(parent)
        nick_frame.pack(pady=5, fill="x", padx=10)
        
        ctk.CTkLabel(nick_frame, text="Nickname korisnika:").pack(side="left", padx=5)
        self.nickname_entry = ctk.CTkEntry(nick_frame, width=200, placeholder_text="Unesi nickname...")
        self.nickname_entry.pack(side="left", padx=5, fill="x", expand=True)
        
        # Broj dana
        days_frame = ctk.CTkFrame(parent)
        days_frame.pack(pady=5, fill="x", padx=10)
        
        ctk.CTkLabel(days_frame, text="Broj dana:").pack(side="left", padx=5)
        self.days_entry = ctk.CTkEntry(days_frame, width=100, placeholder_text="30")
        self.days_entry.pack(side="left", padx=5)
        
        ctk.CTkButton(days_frame, text="🎯 Koristi trenutni HW ID", command=self.use_current_hardware_id).pack(side="left", padx=10)
        
        # Generiranje ključa
        ctk.CTkButton(parent, text="🔑 Generiraj Ključ", command=self.generate_key).pack(pady=10)
        
        # Generirani ključ
        ctk.CTkLabel(parent, text="Generirani ključ:").pack(pady=(10, 5))
        self.generated_key_text = ctk.CTkTextbox(parent, height=100, width=600)
        self.generated_key_text.pack(pady=5, padx=20, fill="x")
        
        # Copy button
        ctk.CTkButton(parent, text="📋 Kopiraj Ključ", command=self.copy_generated_key).pack(pady=5)

    def setup_history_tab(self, parent):
        """Postavi tab za pregled evidencije produženja."""
        ctk.CTkLabel(parent, text="📊 Evidencija Produženja Licence", 
                    font=("Arial", 16, "bold")).pack(pady=10)
        
        # Kontrole za filtriranje
        filter_frame = ctk.CTkFrame(parent)
        filter_frame.pack(pady=10, padx=10, fill="x")
        
        ctk.CTkLabel(filter_frame, text="Filtriraj po:").pack(side="left", padx=5)
        
        self.filter_nickname = ctk.CTkEntry(filter_frame, placeholder_text="Nickname...", width=150)
        self.filter_nickname.pack(side="left", padx=5)
        
        self.filter_hardware_id = ctk.CTkEntry(filter_frame, placeholder_text="Hardware ID...", width=150)
        self.filter_hardware_id.pack(side="left", padx=5)
        
        ctk.CTkButton(filter_frame, text="🔍 Primijeni Filter", command=self.refresh_history).pack(side="left", padx=10)
        ctk.CTkButton(filter_frame, text="📤 Export CSV", command=self.export_history).pack(side="left", padx=5)
        ctk.CTkButton(filter_frame, text="🔄 Osvježi", command=self.refresh_history).pack(side="left", padx=5)
        
        # Tablica za prikaz evidencije
        history_frame = ctk.CTkFrame(parent)
        history_frame.pack(pady=10, padx=10, fill="both", expand=True)
        
        # Kreiraj scrollable frame za prikaz podataka
        self.history_tree = ctk.CTkTextbox(history_frame, height=300)
        self.history_tree.pack(pady=10, padx=10, fill="both", expand=True)
        
        # Učitaj početne podatke
        self.refresh_history()

    def setup_reset_tab(self, parent):
        """Postavi tab za resetovanje licence."""
        ctk.CTkLabel(parent, text="🔄 Resetovanje Licence", 
                    font=("Arial", 16, "bold")).pack(pady=10)
        
        ctk.CTkLabel(parent, text="Ovo će potpuno resetovati licencu i omogućiti novi probni period.", 
                    wraplength=600, justify="left").pack(pady=10, padx=10)
        
        ctk.CTkButton(parent, text="🔄 Resetuj Licencu", command=self.reset_license, 
                     fg_color="orange", hover_color="darkorange", height=40).pack(pady=20)

    def refresh_history(self):
        """Osvježi prikaz evidencije produženja."""
        try:
            nickname_filter = self.filter_nickname.get().strip()
            hardware_id_filter = self.filter_hardware_id.get().strip()
            
            extensions = extension_history.get_extension_history()
            
            # Primijeni filtere
            if nickname_filter:
                extensions = [ext for ext in extensions if nickname_filter.lower() in ext.get('nickname', '').lower()]
            if hardware_id_filter:
                extensions = [ext for ext in extensions if hardware_id_filter in ext.get('hardware_id', '')]
            
            # Sortiraj po datumu (najnovije prvo)
            extensions.sort(key=lambda x: x.get('timestamp', ''), reverse=True)
            
            # Prikaži u textboxu
            self.history_tree.delete("1.0", "end")
            
            if not extensions:
                self.history_tree.insert("1.0", "Nema zapisa o produženjima.")
                return
            
            header = f"{'Datum':<20}             |             {'Nickname':<15}             |             {'Hardware ID':<15}            |      {'Dana':<6}      |      {'Produžio':<10}      \n"
            separator = "=" * 85 + "\n"
            self.history_tree.insert("1.0", separator + header + separator)
            
            for ext in extensions:
                timestamp = ext.get('timestamp', '')[:16].replace('T', ' ')
                nickname = ext.get('nickname', '')[:14]
                hardware_id = ext.get('hardware_id', '')[:16]
                days = str(ext.get('extension_days', ''))
                extended_by = ext.get('extended_by', '')[:9]
                
                row = f"{timestamp:<20}    |             {nickname:<15}                            {hardware_id:<15}                 {days:<6}             {extended_by:<10}\n"
                self.history_tree.insert("end", row)  
                
        except Exception as e:
            self.history_tree.delete("1.0", "end")
            self.history_tree.insert("1.0", f"Greška pri učitavanju evidencije: {e}")

    def export_history(self):
        """Izvezi evidenciju u CSV."""
        try:
            filename = filedialog.asksaveasfilename(
                defaultextension=".csv",
                filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
                title="Spremi evidenciju kao CSV..."
            )
            if filename:
                if extension_history.export_history_to_csv(filename):
                    messagebox.showinfo("Uspjeh", f"Evidencija uspješno izvezena u: {filename}")
                else:
                    messagebox.showerror("Greška", "Greška pri izvozu evidencije!")
        except Exception as e:
            messagebox.showerror("Greška", f"Ne mogu spremiti evidenciju: {e}")

    def reset_license(self):
        """Resetuje licencu - briše sve postojeće podatke i omogućava novi trial."""
        result = messagebox.askyesno(
            "Resetovanje Licence", 
            "⚠️  UPOZORENJE  ⚠️\n\n"
            "Ovo će potpuno resetovati vašu licencu.\n\n"
            "✅ Dobijate novi probni period\n"
            "❌ Gubite preostale dane iz trenutne licence\n\n"
            "Da li ste sigurni da želite resetovati licencu?"
        )
        
        if result:
            try:
                tlm = TrialLicenseManager(trial_days=TRIAL_DAYS)
                success = tlm.reset_license()
                
                if success:
                    messagebox.showinfo(
                        "Licenca Resetovana", 
                        "✅ Licenca je uspješno resetovana!\n\n"
                        "Sada možete aktivirati novi probni period."
                    )
                    # Automatski aktiviraj novi trial
                    init_result = tlm.initialize_trial()
                    if init_result.status == LicenseStatus.VALID:
                        messagebox.showinfo(
                            "Novi Trial Aktivan", 
                            f"🎉 Novi probni period aktiviran!\n\n"
                            f"Trajanje: {init_result.days_remaining} dana\n"
                            f"Hardware ID: {init_result.hardware_id[:8]}..."
                        )
                    self.refresh_license()
                else:
                    messagebox.showerror("Greška", "❌ Greška pri resetovanju licence!")
                    
            except Exception as e:
                messagebox.showerror("Greška", f"❌ Došlo je do greške: {str(e)}")

    def use_current_hardware_id(self):
        """Koristi trenutni hardware ID za generiranje ključa."""
        tlm = TrialLicenseManager(trial_days=TRIAL_DAYS)
        hardware_id = tlm.get_hardware_id()
        self.hardware_id_entry.delete(0, "end")
        self.hardware_id_entry.insert(0, hardware_id)

    def apply_extension(self):
        """Primijeni ključ za produženje licence (na korisničkom računalu)."""
        extension_key = self.extension_entry.get("1.0", "end").strip()
        nickname = "Korisnik"  # Možete dodati polje za nickname u korisničkom interfejsu
        
        # Očisti ključ - ukloni sve razmake i nove redove unutar ključa
        extension_key = re.sub(r'\s+', '', extension_key)
        
        if not extension_key:
            messagebox.showwarning("Upozorenje", "Unesi ključ za produženje!")
            return
        
        self.result_label.configure(text="Provjeravam ključ...", text_color="yellow")
        self.update()
        
        result = produzi_licencu(extension_key, nickname)
        
        if result["success"]:
            self.result_label.configure(text=result["message"], text_color="green")
            messagebox.showinfo("Uspjeh", result["message"])
            self.refresh_license()  # Osvježi prikaz licence
        else:
            self.result_label.configure(text=result["message"], text_color="red")
            messagebox.showerror("Greška", result["message"])

    def generate_key(self):
        """Generiraj ključ za produženje (samo na admin računalu)."""
        try:
            hardware_id = self.hardware_id_entry.get().strip()
            nickname = self.nickname_entry.get().strip() or "Korisnik"
            days_text = self.days_entry.get().strip()
            
            if not hardware_id:
                messagebox.showwarning("Upozorenje", "Unesi hardware ID korisnika!")
                return
            
            if not days_text:
                days = 30
            else:
                days = int(days_text)
                
            if days <= 0:
                messagebox.showwarning("Upozorenje", "Broj dana mora biti pozitivan!")
                return
            
            extension_key = generiraj_kljuc_za_korisnika(hardware_id, days, nickname)
            
            self.generated_key_text.delete("1.0", "end")
            self.generated_key_text.insert("1.0", extension_key)
            
            messagebox.showinfo("Ključ generiran", 
                              f"✅ Ključ za {days} dana je generiran!\n\n"
                              f"👤 Korisnik: {nickname}\n"
                              f"🔐 Hardware ID: {hardware_id}\n\n"
                              f"📋 Ključ je automatski kopiran u clipboard!\n\n"
                              f"Pošaljite ovaj ključ korisniku.")
            
            # Automatski kopiraj u clipboard
            self.clipboard_clear()
            self.clipboard_append(extension_key)
            
            # Osvježi evidenciju
            self.refresh_history()
            
        except ValueError:
            messagebox.showerror("Greška", "Unesi ispravan broj dana!")
        except Exception as e:
            messagebox.showerror("Greška", f"Greška pri generiranju: {str(e)}")

    def copy_generated_key(self):
        """Kopiraj generirani ključ u clipboard."""
        key = self.generated_key_text.get("1.0", "end").strip()
        if key:
            self.clipboard_clear()
            self.clipboard_append(key)
            messagebox.showinfo("Kopirano", "Ključ je kopiran u clipboard!")

    def append_log(self, text):
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        try:
            self.log_box.insert("end", f"[{now}] {text}\n")
            self.log_box.see("end")
            self.status_bar.configure(text=text)
        except Exception:
            print(f"[{now}] {text}")

    # ---------- Progress callback ----------
    def progress_callback(self, current, total, phase=None):
        try:
            fraction = current / total if total else 0
            self.after(0, lambda: self.progress_bar.set(fraction))
            
            # Ažuriraj progress label sa fazom
            if phase:
                self.after(0, lambda: self.progress_label.configure(
                    text=f"{phase}: {current}/{total} ({fraction*100:.1f}%)"
                ))
            
            # Ažuriraj horizontalne statuse ako je provjera proxyja
            if phase and "HTTP" in phase:
                match = re.search(r'HTTP \((\d+)\)', phase)
                if match:
                    count = match.group(1)
                    self.after(0, lambda: self.status_labels['http'].configure(text=f"HTTP: {count}"))
            elif phase and "SOCKS4" in phase:
                match = re.search(r'SOCKS4 \((\d+)\)', phase)
                if match:
                    count = match.group(1)
                    self.after(0, lambda: self.status_labels['socks4'].configure(text=f"SOCKS4: {count}"))
            elif phase and "SOCKS5" in phase:
                match = re.search(r'SOCKS5 \((\d+)\)', phase)
                if match:
                    count = match.group(1)
                    self.after(0, lambda: self.status_labels['socks5'].configure(text=f"SOCKS5: {count}"))
                    
        except Exception as e:
            self.gui_queue.put(("log", f"[ERR] progress_callback: {e}"))

    # ---------- Start / worker ----------
    def on_start(self):
        valid, poruka, days, info = provjeri_licencu()
        if not valid:
            # ako FIRST_RUN ponudimo inicijalizaciju
            if "prvo" in poruka.lower() or "probno" in poruka.lower():
                if messagebox.askyesno("Probni period", "Nije aktivna licenca. Aktivirati probni period?"):
                    tlm = TrialLicenseManager(trial_days=TRIAL_DAYS)
                    init_res = tlm.initialize_trial()
                    if init_res.status != LicenseStatus.VALID:
                        messagebox.showerror("Licenca", f"Ne mogu aktivirati: {init_res.message}")
                        return
                else:
                    return
            else:
                messagebox.showerror("Licenca", f"Licenca nije validna: {poruka}")
                return

        self.start_button.configure(state="disabled")
        self.progress_bar.set(0)
        self.progress_label.configure(text="Pokretanje...")
        self.log_box.delete("0.0", "end")
        
        # Resetuj status labele
        for label in self.status_labels.values():
            label.configure(text=label.cget("text").split(":")[0] + ": 0")
        
        self.log_sync("[RUN] Pokrenuto od strane korisnika.")

        cfg = configparser.ConfigParser()
        tokens = {"TOKEN": None, "CHAT_ID": None}
        if os.path.exists("config.ini"):
            cfg.read("config.ini")
            if "TELEGRAM" in cfg:
                tokens["TOKEN"] = cfg["TELEGRAM"].get("TOKEN", None)
                tokens["CHAT_ID"] = cfg["TELEGRAM"].get("CHAT_ID", None)

        thread = threading.Thread(target=self.background_worker, args=(tokens,), daemon=True)
        self.worker_thread = thread
        thread.start()

    def background_worker(self, tokens):
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

        async def logger_async_wrapper(msg):
            await self.log_async(msg)

        def logger_sync_wrapper(msg):
            self.after(0, lambda: self.gui_queue.put(("log", msg)))

        def progress_cb(i, total, phase=None):
            self.after(0, lambda: self.progress_callback(i, total, phase))

        try:
            loop.run_until_complete(glavni_async(logger_async_wrapper, logger_sync_wrapper, progress_cb, tokens))
        except Exception as e:
            self.after(0, lambda: self.gui_queue.put(("log", f"[ERR] Worker exception: {e}")))
        finally:
            self.after(0, lambda: self.start_button.configure(state="normal"))
            self.after(0, lambda: self.progress_bar.set(1.0))
            self.after(0, lambda: self.progress_label.configure(text="Završeno!"))
            self.after(0, lambda: self.gui_queue.put(("log", "[INFO] Worker je završio."))

    def on_close(self):
        if messagebox.askokcancel("Zatvori", "Želiš li zatvoriti aplikaciju?"):
            self.destroy()

# ============================== Pokretanje ==================================
def check_license_and_show_dialog():
    """
    Poziva se prije pokretanja GUI-a. Ako nema licence, nudi inicijalizaciju probnog perioda.
    Vraća True ako možemo nastaviti (licenca OK ili aktivirana), False ako treba prekinuti.
    """
    tlm = TrialLicenseManager(trial_days=TRIAL_DAYS)
    validation_result = tlm.validate_license()

    if validation_result.status == LicenseStatus.FIRST_RUN:
        # Prvo pokreni Tkinter root window za messagebox
        root = ctk.CTk()
        root.withdraw()  # Sakrij glavni prozor
        
        odgovor = messagebox.askyesno(
            'Aktivacija probnog razdoblja',
            'Dobrodošli! Ovo je vaše prvo pokretanje.\n\nŽelite li aktivirati probno razdoblje od 7 dana?'
        )
        
        if odgovor:
            init_result = tlm.initialize_trial()
            if init_result.status == LicenseStatus.VALID:
                messagebox.showinfo(
                    'Probno razdoblje aktivirano',
                    f'✅ Probno razdoblje uspješno aktivirano!\n\n📅 Trajanje: {init_result.days_remaining} dana\n🔐 Hardverski ID: {init_result.hardware_id[:8]}...\n\nSada možete koristiti sve značajke programa.\n\nZa punu verziju nakon isteka probnog roka:\nTelegram: @Tamburica'
                )
                root.destroy()
                return True
            else:
                messagebox.showerror('Pogreška', f'Neuspješna aktivacija: {init_result.message}')
                root.destroy()
                return False
        else:
            messagebox.showinfo(
                'Odustali ste',
                'Niste aktivirali probno razdoblje.\n\nProgram se zatvara.'
            )
            root.destroy()
            return False

    elif validation_result.status == LicenseStatus.VALID:
        if validation_result.days_remaining <= 1:  # Upozori 3 dana prije isteka
            root = ctk.CTk()
            root.withdraw()
            messagebox.showwarning(
                'Upozorenje - Probno razdoblje uskoro istječe',
                f'Probno razdoblje istječe za {validation_result.days_remaining} dana.\n\nZa punu verziju, kontaktirajte nas:\nTelegram: @Tamburica'
            )
            root.destroy()
        return True

    elif validation_result.status == LicenseStatus.EXPIRED:
        root = ctk.CTk()
        root.withdraw()
        messagebox.showerror(
            'Probno razdoblje je isteklo',
            f'Probno razdoblje za ovaj program je isteklo.\n\nZa punu verziju, kontaktirajte nas:\nTelegram: @Tamburica\n\nHardverski ID: {validation_result.hardware_id[:8]}...'
        )
        root.destroy()
        return False

    elif validation_result.status == LicenseStatus.TAMPERED:
        root = ctk.CTk()
        root.withdraw()
        messagebox.showerror(
            'Pogreška licence',
            'Otkrivena je manipulacija datotekom licence!\n\nPonovno preuzmite program s izvornog izvora.'
        )
        root.destroy()
        return False

    else:
        root = ctk.CTk()
        root.withdraw()
        messagebox.showerror(
            'Pogreška licence',
            f'Došlo je do pogreške prilikom provjere licence:\n{validation_result.message}'
        )
        root.destroy()
        return False

if __name__ == "__main__":
    # Prvo provjeri / inicijaliziraj licencu - prije GUI-a
    ok = check_license_and_show_dialog()
    if not ok:
        # prestani
        sys.exit(1)

    app = ProxyApp()
    app.mainloop()