from .base import CorrelationRule
from .brute_force import BruteForceSuccess
from .cloud_meta import CloudMetadataAbuse
from .c2_beacon import C2Beacon
from .credential import CredentialAccess
from .dns_tunnel import DNSTunneling
from .execution import ExecutionChain
from .exfil import DataStagingExfil
from .lateral import LateralMovement
from .priv_esc import PrivilegeEscalationChain
from .registry import RegistryPersistence

DEFAULT_RULES: list[type[CorrelationRule]] = [
    BruteForceSuccess,
    PrivilegeEscalationChain,
    LateralMovement,
    ExecutionChain,
    C2Beacon,
    DataStagingExfil,
    DNSTunneling,
    RegistryPersistence,
    CredentialAccess,
    CloudMetadataAbuse,
]

__all__ = [
    "CorrelationRule",
    "DEFAULT_RULES",
    "BruteForceSuccess",
    "PrivilegeEscalationChain",
    "LateralMovement",
    "ExecutionChain",
    "C2Beacon",
    "DataStagingExfil",
    "DNSTunneling",
    "RegistryPersistence",
    "CredentialAccess",
    "CloudMetadataAbuse",
]
