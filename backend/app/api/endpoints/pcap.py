import uuid
from pathlib import Path
from fastapi import APIRouter, BackgroundTasks, File, HTTPException, UploadFile
from app.core.config import settings
from app.schemas.pcap import PcapAnalysisResponse
from app.services.pcap_parser import analyze_pcap_file
from app.utils.security import cleanup_temp_file

router = APIRouter(prefix="/api/pcap", tags=["PCAP Analysis"])

ALLOWED_EXTENSIONS = {".pcap", ".pcapng"}
PCAP_MAGIC_BYTES = {
    b"\xd4\xc3\xb2\xa1",  # PCAP little-endian (microsecond)
    b"\xa1\xb2\xc3\xd4",  # PCAP big-endian (microsecond)
    b"\x4d\x3c\xb2\xa1",  # PCAP little-endian (nanosecond)
    b"\xa1\xb2\x3c\x4d",  # PCAP big-endian (nanosecond)
    b"\x0a\x0d\x0d\x0a",  # PCAPNG Section Header Block
}

UPLOAD_DIR = Path(__file__).resolve().parents[3] / "uploads"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)


@router.post("/upload", response_model=PcapAnalysisResponse)
async def upload_pcap(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
):
    if not file.filename:
        raise HTTPException(status_code=400, detail="Missing filename.")

    ext = Path(file.filename).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid file extension '{ext}'. Only .pcap and .pcapng are supported.",
        )

    max_bytes = settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024
    contents = await file.read()

    if len(contents) == 0:
        raise HTTPException(status_code=400, detail="Uploaded capture file is empty.")

    if len(contents) > max_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"File exceeds maximum allowed size of {settings.MAX_UPLOAD_SIZE_MB} MB.",
        )

    if contents[:4] not in PCAP_MAGIC_BYTES:
        raise HTTPException(
            status_code=400,
            detail="Invalid PCAP magic bytes. File is corrupted or not a valid packet capture.",
        )

    safe_filename = f"{uuid.uuid4().hex}{ext}"
    temp_path = UPLOAD_DIR / safe_filename

    with open(temp_path, "wb") as f:
        f.write(contents)

    try:
        result = await analyze_pcap_file(str(temp_path), original_filename=file.filename)
    except Exception:
        cleanup_temp_file(str(temp_path))
        raise

    background_tasks.add_task(cleanup_temp_file, str(temp_path))
    return result