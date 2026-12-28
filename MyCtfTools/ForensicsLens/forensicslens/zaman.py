"""Tarih biçimleri. Hepsi UTC okunur, yanında Türkiye saati yazılır."""
import datetime as dt

SIFIR = dt.datetime(1970, 1, 1)


def yazi(d):
    if d is None:
        return "?"
    return d.strftime("%Y-%m-%d %H:%M:%S") if d.year > 1000 else "?"


def unix(s):
    """Saniye → datetime (UTC), anlamsızsa None"""
    try:
        d = SIFIR + dt.timedelta(seconds=float(s))
        return d if 1980 <= d.year <= 2100 else None
    except (OverflowError, ValueError, TypeError):
        return None


def filetime(n):
    """Windows: 1601'den beri 100 nanosaniye"""
    return unix(n / 10_000_000 - 11_644_473_600) if n else None


def chrome(n):
    return unix(n / 1_000_000 - 11_644_473_600) if n else None


def mac(n):
    """2001'den beri saniye"""
    return unix(n + 978_307_200) if n else None


def tarih(s):
    """Unix saniye → yazı"""
    return yazi(unix(s)) + " UTC" if unix(s) else "?"


def tr(d):
    """2025-01-01 10:00:00 UTC (Türkiye 13:00:00)"""
    if d is None:
        return "?"
    t = d + dt.timedelta(hours=3)
    return f"{yazi(d)} UTC (Türkiye {t.strftime('%H:%M:%S') if t.date() == d.date() else t.strftime('%d.%m %H:%M:%S')})"
