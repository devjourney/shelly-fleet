DEFAULT_SUBNET = "192.168.1.0/24"
SHELLY_AUTH_USER = "admin"

DEFAULT_RPC_TIMEOUT = 4.0
DEFAULT_BACKUP_RPC_TIMEOUT = 15.0
DEFAULT_BACKUP_REBOOT_DELAY_MS = 1000
DEFAULT_BACKUP_INITIAL_WAIT = 8.0
DEFAULT_BACKUP_POLL_INTERVAL = 3.0
DEFAULT_BACKUP_WAIT_TIMEOUT = 180.0
DEFAULT_BACKUP_CHUNK_SIZE = 1024
DEFAULT_SCAN_TIMEOUT = 1.5
DEFAULT_SCAN_CONNECT_TIMEOUT = 0.75
DEFAULT_MDNS_BROWSE_TIME = 5.0
DEFAULT_MDNS_RESOLVE_TIMEOUT = 3.0
SHELLY_MDNS_SERVICE_TYPE = "_shelly._tcp.local."

DEFAULT_RPC_CONCURRENCY = 32
DEFAULT_SCAN_CONCURRENCY = 64

SHELLY_DISCOVERY_PATH = "/shelly"
RPC_SHELLY_LIST_METHODS_PATH = "/rpc/Shelly.ListMethods"
RPC_SHELLY_LIST_TIMEZONES_PATH = "/rpc/Shelly.ListTimezones"
RPC_GET_STATUS_PATH = "/rpc/Shelly.GetStatus"
RPC_CHECK_UPDATE_STABLE_PATH = "/rpc/Shelly.CheckForUpdate?stage=stable"
RPC_UPDATE_STABLE_PATH = "/rpc/Shelly.Update?stage=stable"
RPC_WIFI_GET_CONFIG_PATH = "/rpc/WiFi.GetConfig"
RPC_CLOUD_GET_CONFIG_PATH = "/rpc/Cloud.GetConfig"
RPC_CLOUD_SET_CONFIG_PATH = "/rpc/Cloud.SetConfig"
RPC_CLOUD_GET_STATUS_PATH = "/rpc/Cloud.GetStatus"
RPC_MATTER_GET_CONFIG_PATH = "/rpc/Matter.GetConfig"
RPC_MATTER_SET_CONFIG_PATH = "/rpc/Matter.SetConfig"
RPC_MATTER_GET_STATUS_PATH = "/rpc/Matter.GetStatus"
RPC_MODBUS_GET_CONFIG_PATH = "/rpc/Modbus.GetConfig"
RPC_MODBUS_SET_CONFIG_PATH = "/rpc/Modbus.SetConfig"
RPC_MODBUS_GET_STATUS_PATH = "/rpc/Modbus.GetStatus"
RPC_BLE_GET_CONFIG_PATH = "/rpc/BLE.GetConfig"
RPC_BLE_GET_STATUS_PATH = "/rpc/BLE.GetStatus"
RPC_MQTT_GET_CONFIG_PATH = "/rpc/MQTT.GetConfig"
RPC_MQTT_GET_STATUS_PATH = "/rpc/MQTT.GetStatus"
RPC_SCRIPT_LIST_PATH = "/rpc/Script.List"
RPC_SCRIPT_GET_STATUS_PATH = "/rpc/Script.GetStatus"
RPC_KVS_GET_PATH = "/rpc/KVS.Get"
RPC_SYS_GET_CONFIG_PATH = "/rpc/Sys.GetConfig"
RPC_SYS_SET_CONFIG_PATH = "/rpc/Sys.SetConfig"
RPC_SYS_GET_STATUS_PATH = "/rpc/Sys.GetStatus"
RPC_SYS_CREATE_BACKUP_PATH = "/rpc/Sys.CreateBackup"
RPC_SYS_DOWNLOAD_BACKUP_PATH = "/rpc/Sys.DownloadBackup"
RPC_SYS_UPLOAD_BACKUP_PATH = "/rpc/Sys.UploadBackup"
RPC_SYS_RESTORE_BACKUP_PATH = "/rpc/Sys.RestoreBackup"
RPC_SHELLY_REBOOT_PATH = "/rpc/Shelly.Reboot"
RPC_SHELLY_SET_AUTH_PATH = "/rpc/Shelly.SetAuth"

DEVICE_HEADERS = [
    "ip",
    "generation",
    "model_or_type",
    "app",
    "id_or_mac",
    "version",
    "auth_enabled",
    "name",
]

UPDATE_OUTPUT_HEADERS = [
    "ip",
    "name",
    "current_firmware_version",
    "available_firmware_version",
    "auth_required",
]
