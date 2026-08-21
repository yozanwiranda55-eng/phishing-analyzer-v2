"""
report_builder.py
Helper untuk merapikan struktur data hasil pipeline analisa sebelum
ditampilkan/disimpan. Yang paling penting: strip_raw_bytes() memastikan
konten mentah attachment TIDAK PERNAH ikut tersimpan ke database/JSON.
"""

import copy


def strip_raw_bytes(parsed_eml: dict) -> dict:
    """
    Return salinan parsed_eml TANPA key '_raw_bytes' di masing-masing
    attachment. Dipakai sebelum data disimpan ke history/database atau
    diserialisasi ke JSON untuk export.
    """
    clean = copy.deepcopy(parsed_eml)
    for att in clean.get("attachments", []):
        att.pop("_raw_bytes", None)
    return clean


def build_full_result(filename, analyzed_at, parsed, header_result, iocs,
                       enrichment, risk, yara_results, oletools_results):
    """Susun satu dict hasil analisa lengkap, siap disimpan/ditampilkan/di-export."""
    return {
        "filename": filename,
        "analyzed_at": analyzed_at,
        "parsed": strip_raw_bytes(parsed),
        "header_result": header_result,
        "iocs": iocs,
        "enrichment": enrichment,
        "risk": risk,
        "yara_results": yara_results,
        "oletools_results": oletools_results,
    }
