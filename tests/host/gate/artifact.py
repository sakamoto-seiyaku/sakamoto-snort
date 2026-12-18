"""Select a production-verified artifact for the pinned Host gate."""
import os
from pathlib import Path
import sys

from check_inventory import ROOT
from check_boundaries import PATCH, PIN

sys.path.insert(0, str(ROOT/"tools/product"))
from host_artifact_identity import (
    MANIFEST, STAGE, STALE, artifact_lock_path, compute_product_fingerprint,
    parse_properties, product_sources, verify_artifact_manifest,
)


def verified_artifact(explicit=None):
    explicit = explicit or os.getenv("SAKAMOTO_CORE_HOST_ARTIFACT") or os.getenv("PRODUCT_ARTIFACT_DIR")
    output = ROOT/"build-output"
    choices = [Path(explicit).absolute()] if explicit else [
        p.parent for pattern in ("*/.sakamoto-product-artifact", "*/*/.sakamoto-product-artifact")
        for p in output.glob(pattern) if not p.is_symlink()]
    stage = parse_properties(STAGE/"host-vpp-stage.properties")
    if (stage.get("vpp.base.revision") != PIN or stage.get("vpp.core.patch.sha256") != PATCH
            or stage.get("vpp.stage.profile") != "host"):
        raise ValueError("wrong pinned Host stage")
    candidates = [p for p in choices if (p/MANIFEST).is_file() and not p.is_symlink()
                  and not p.name.startswith(".") and p.resolve().is_relative_to(output.resolve())]
    fingerprint = compute_product_fingerprint()
    reasons = []
    for path in sorted(candidates, key=lambda p: (p/MANIFEST).stat().st_mtime_ns, reverse=True):
        try:
            return verify_artifact_manifest(path, stage=STAGE, fingerprint=fingerprint)
        except (OSError, KeyError, ValueError, RuntimeError) as exc:
            reasons.append(str(exc))
    raise ValueError(reasons[0] if reasons else "no verified Host artifact: "+str(explicit or output))


if __name__ == "__main__":
    print(compute_product_fingerprint())
