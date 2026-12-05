"""QDS-Guard: quantum-inspired threat detection for teleportation-based
Quantum Digital Signatures (no AI/ML)."""
__version__ = "1.0.0"

from .detector import DetectorConfig, Threat, ThreatDetector, derive_thresholds  # noqa: E402
from .ledger import Ledger  # noqa: E402
from .protocol import ChannelConfig, QDSNetwork, Signature  # noqa: E402

__all__ = ["__version__", "DetectorConfig", "Threat", "ThreatDetector", "derive_thresholds",
           "Ledger", "ChannelConfig", "QDSNetwork", "Signature"]
