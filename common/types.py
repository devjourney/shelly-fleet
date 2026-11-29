from typing import Any, TypeAlias, TypedDict

CsvRow: TypeAlias = dict[str, str]
FlatRow: TypeAlias = dict[str, Any]


class DiscoveredDeviceRow(TypedDict):
    ip: str
    generation: str
    model_or_type: str | None
    app: str | None
    id_or_mac: str | None
    version: str | None
    auth_enabled: bool | None
    name: str | None


class UpdateResultRow(TypedDict, total=False):
    ip: str
    name: str
    previous_firmware_version: str
    current_firmware_version: str
    available_firmware_version: str
    auth_required: bool
    error: str
    up_to_date: bool
    update_requested: bool
    update_applied: bool
    status: str
