"""Signatures the Google SecOps collector reads from the expectations."""

from pyoaev.signatures.signature_type import SignatureType
from pyoaev.signatures.types import MatchTypes, SignatureTypes

SUPPORTED_SIGNATURES: list[SignatureType] = [
    SignatureType(
        SignatureTypes.SIG_TYPE_PARENT_PROCESS_NAME,
        match_type=MatchTypes.MATCH_TYPE_SIMPLE,
    ),
    SignatureType(
        SignatureTypes.SIG_TYPE_SOURCE_IPV4_ADDRESS,
        match_type=MatchTypes.MATCH_TYPE_SIMPLE,
    ),
    SignatureType(
        SignatureTypes.SIG_TYPE_SOURCE_IPV6_ADDRESS,
        match_type=MatchTypes.MATCH_TYPE_SIMPLE,
    ),
    SignatureType(
        SignatureTypes.SIG_TYPE_TARGET_IPV4_ADDRESS,
        match_type=MatchTypes.MATCH_TYPE_SIMPLE,
    ),
    SignatureType(
        SignatureTypes.SIG_TYPE_TARGET_IPV6_ADDRESS,
        match_type=MatchTypes.MATCH_TYPE_SIMPLE,
    ),
    SignatureType(
        SignatureTypes.SIG_TYPE_TARGET_HOSTNAME_ADDRESS,
        match_type=MatchTypes.MATCH_TYPE_SIMPLE,
    ),
    SignatureType(SignatureTypes.SIG_TYPE_START_DATE),
    SignatureType(SignatureTypes.SIG_TYPE_END_DATE),
]
