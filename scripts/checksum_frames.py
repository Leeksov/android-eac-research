"""Cache synthetic entry frames of 0x1DEA88 (synthetic_frames(0,200)) for the checksum stream."""
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from analyze_1dea88_selector import synthetic_frames
OUT = Path(__file__).resolve().parent / "checksum_frames_cache.json"

def load():
    if OUT.exists():
        return json.loads(OUT.read_text())
    rows, _ = synthetic_frames(0, 200)
    data = [{"frame_hex": r["frame_hex"], "context_pointer": r["context_pointer"]} for r in rows]
    OUT.write_text(json.dumps(data))
    return data

if __name__ == "__main__":
    d = load(); print(len(d), d[0]["context_pointer"])
