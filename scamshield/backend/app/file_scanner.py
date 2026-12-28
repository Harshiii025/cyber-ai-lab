"""Safe, static file inspection. Uploaded files are never executed or sent to a third party."""
from __future__ import annotations

import hashlib
import io
from pathlib import PurePosixPath
import zipfile


MAX_FILE_BYTES = 10 * 1024 * 1024
SUSPICIOUS_ARCHIVE_SUFFIXES = {
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jar", ".hta"
}


def analyze_file_bytes(data: bytes, filename: str, content_type: str = "") -> dict:
    if not data:
        raise ValueError("The uploaded file is empty.")
    if len(data) > MAX_FILE_BYTES:
        raise ValueError("File exceeds the 10 MB limit.")

    safe_name = PurePosixPath((filename or "uploaded-file").replace("\\", "/")).name
    digest = hashlib.sha256(data).hexdigest()
    findings: list[str] = []
    score = 0
    file_type = "unknown"
    details = {}

    if data.startswith(b"MZ"):
        file_type = "Windows PE executable"
        findings.append("The file has a Windows executable (MZ) signature. Only its signature and hash were inspected.")
        score += 5
    elif data.startswith(b"%PDF-"):
        file_type = "PDF document"
        findings.append("PDF document signature detected. Embedded scripts and links were not deeply inspected.")
    elif data.startswith(b"\x7fELF"):
        file_type = "ELF executable"
        findings.append("The file has a Linux ELF executable signature. It was not executed.")
        score += 5
    elif data.startswith(b"PK\x03\x04"):
        file_type = "ZIP archive"
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                entries = archive.infolist()
                names = [entry.filename for entry in entries]
                traversal = [
                    name for name in names
                    if name.startswith(("/", "\\")) or ".." in PurePosixPath(name.replace("\\", "/")).parts
                ]
                executable_entries = [
                    name for name in names
                    if PurePosixPath(name).suffix.lower() in SUSPICIOUS_ARCHIVE_SUFFIXES
                ]
                total_uncompressed = sum(entry.file_size for entry in entries)
                total_compressed = max(1, sum(entry.compress_size for entry in entries))
                details = {
                    "archive_entries": len(entries),
                    "contains_android_manifest": "AndroidManifest.xml" in names,
                    "contains_signature_file": any(
                        name.startswith("META-INF/") and name.upper().endswith((".RSA", ".DSA", ".EC"))
                        for name in names
                    ),
                    "suspicious_entry_count": len(executable_entries),
                    "path_traversal_entry_count": len(traversal),
                    "uncompressed_bytes": total_uncompressed,
                }
                if traversal:
                    score += 35
                    findings.append("The archive contains path-traversal-style entry names. Do not extract it on a production system.")
                if executable_entries:
                    score += min(30, 10 + 5 * len(executable_entries))
                    findings.append("The archive contains executable or script-like entries: " +
                                    ", ".join(executable_entries[:5]) + ".")
                if total_uncompressed > 100 * 1024 * 1024 or total_uncompressed / total_compressed > 200:
                    score += 25
                    findings.append("The archive has an unusually high expansion size or compression ratio.")
                if details["contains_android_manifest"]:
                    file_type = "APK-like archive"
                    findings.append("AndroidManifest.xml was found. This MVP does not decode binary manifest permissions or validate the signing certificate.")
                elif not findings:
                    findings.append("ZIP archive structure inspected. No listed static warning indicators were found.")
        except zipfile.BadZipFile:
            score += 20
            findings.append("The file has a ZIP signature but is not a valid readable ZIP archive.")
    else:
        file_type = "unrecognised file"
        findings.append("A SHA-256 fingerprint was created. File content was not executed or uploaded for malware scanning.")

    score = min(100, score)
    risk = "high" if score >= 55 else "suspicious" if score >= 25 else "low"
    return {
        "kind": "file", "risk": risk, "score": score,
        "title": {"high": "High-risk file indicators found",
                  "suspicious": "File needs further inspection",
                  "low": "No strong static warning indicators found"}[risk],
        "summary": "Static inspection only. A low score does not prove a file is safe.",
        "findings": findings,
        "sha256": digest,
        "details": {"filename": safe_name, "size_bytes": len(data),
                    "content_type": content_type or "not provided",
                    "file_type": file_type, **details},
        "reputation": {"provider": "VirusTotal", "status": "not_configured"},
    }
