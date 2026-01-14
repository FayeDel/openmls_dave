"""
OpenMLS DAVE - Discord Audio/Video End-to-end Encryption

A Python library providing MLS (Message Layer Security) and SFrame bindings
for implementing Discord's DAVE protocol.
"""

from openmls_dave._lib import (
    # Constants
    DAVE_PROTOCOL_VERSION,
    MEDIA_KEY_LENGTH,
    SFRAME_LABEL,

    CommitResult,  # part of Group
    # Key Ratchet
    KeyRatchet,
    KeyRatchetManager,
    # Client
    MlsClient,
    # Group
    MlsGroupWrapper,
    ProcessedMessage,
    SenderKeyRatchet,  # part of KeyRatchet
    # SFrame
    SFrameContext,
    SFrameHeader,
    SFrameMultiContext,
)
from openmls_dave.session import DaveParticipant, DaveSession, SessionState

__version__ = "0.1.0"
__all__ = [
    # Core classes
    "MlsClient",
    "MlsGroupWrapper",
    "CommitResult",
    "ProcessedMessage",
    # SFrame
    "SFrameContext",
    "SFrameHeader",
    "SFrameMultiContext",
    # Key management
    "KeyRatchet",
    "SenderKeyRatchet",
    "KeyRatchetManager",
    # High-level API
    "DaveSession",
    "DaveParticipant",
    "SessionState",
    # Constants
    "DAVE_PROTOCOL_VERSION",
    "SFRAME_LABEL",
    "MEDIA_KEY_LENGTH",
]
