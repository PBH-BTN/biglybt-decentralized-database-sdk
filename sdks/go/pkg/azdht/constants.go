package azdht

// Global transport and storage limits from bep_biglybt_ddb.rst.
const (
	MaxPacketSize  = 8192
	PacketMaxBytes = 1400
	DefaultTimeout = 30000 // ms
	MaxValueSize   = 512

	SeedAddressV4 = "dht.biglybt.com"
	SeedAddressV6 = "dht6.biglybt.com"
	SeedPort      = 6881

	MaxDataSize          = 1317 // 1400 - 26 - 1 - 21 - 21 - 14
	MaxTransferQueueSize = 8388608

	MaxKeysPerPacket  = 255
	MaxValuesPerKey   = 255
	MaxAltContactsReq = 16
)

// Network IDs.
const (
	NWMain       int32 = 0
	NWAzMain     int32 = 0
	NWAzCVS      int32 = 1
	NWAzMainV6   int32 = 3
	NWBiglyBT    int32 = 4
)

// Alternative Network Type IDs.
const (
	ATMLDHTIPv4    uint8 = 1
	ATMLDHTIPv6    uint8 = 2
	ATI2P          uint8 = 3
	ATBiglyBTIPv4  uint8 = 4
	ATBiglyBTIPv6  uint8 = 5
	ATTor          uint8 = 6
)

// Protocol versions.
const (
	ProtocolVersionAzMain         uint8 = 54
	ProtocolVersionAzCVS          uint8 = 54
	ProtocolVersionBiglyBT        uint8 = 55
	ProtocolVersionMinAz          uint8 = 51
	ProtocolVersionMinBiglyBT     uint8 = 51
	ProtocolVersionDivAndCont     uint8 = 6
	ProtocolVersionAntiSpoof      uint8 = 7
	ProtocolVersionNetworks       uint8 = 9
	ProtocolVersionVivaldi        uint8 = 10
	ProtocolVersionRemoveDistVer  uint8 = 11
	ProtocolVersionXferStatus     uint8 = 12
	ProtocolVersionSizeEstimate   uint8 = 13
	ProtocolVersionVendorID       uint8 = 14
	ProtocolVersionGenericNetPos  uint8 = 15
	ProtocolVersionVivaldiFV      uint8 = 16
	ProtocolVersionMoreStats      uint8 = 20
	ProtocolVersionMoreNodeStatus uint8 = 22
	ProtocolVersionLongerLife     uint8 = 23
	ProtocolVersionReplControl    uint8 = 24
	ProtocolVersionRestrictPorts  uint8 = 32
	ProtocolVersionRestrictPorts2 uint8 = 33
	ProtocolVersionRestrictID3    uint8 = 50
	ProtocolVersionPacketFlags    uint8 = 51
	ProtocolVersionAltContacts    uint8 = 52
	ProtocolVersionPacketFlags2   uint8 = 53
	ProtocolVersionProcTime       uint8 = 54
	ProtocolVersionUploadStats    uint8 = 55
)

// Vendor IDs.
const (
	VendorIDAelitis  uint8 = 0x00
	VendorIDShareNet uint8 = 0x01
	VendorIDNone     uint8 = 0xFF
)

// Header flags.
const (
	GFNone        uint8 = 0x00
	GFDHTSleeping uint8 = 0x01
	DefaultFlags2 uint8 = 0xFF
)

// PRUDP Action IDs for AzDHT (note ACT_REPLY_STATS=1033 < ACT_REQUEST_STATS=1034).
const (
	ActRequestPing       int32 = 1024
	ActReplyPing         int32 = 1025
	ActRequestStore      int32 = 1026
	ActReplyStore        int32 = 1027
	ActRequestFindNode   int32 = 1028
	ActReplyFindNode     int32 = 1029
	ActRequestFindValue  int32 = 1030
	ActReplyFindValue    int32 = 1031
	ActReplyError        int32 = 1032
	ActReplyStats        int32 = 1033
	ActRequestStats      int32 = 1034
	ActData              int32 = 1035
	ActRequestKeyBlock   int32 = 1036
	ActReplyKeyBlock     int32 = 1037
	ActRequestQueryStore int32 = 1038
	ActReplyQueryStore   int32 = 1039
)

// DHTUDPPacketData packet types.
const (
	PTReadRequest  uint8 = 0x00
	PTReadReply    uint8 = 0x01
	PTWriteRequest uint8 = 0x02
	PTWriteReply   uint8 = 0x03
)

// Error types.
const (
	ETUnknown                int32 = 0
	ETOriginatorAddressWrong int32 = 1
	ETKeyBlocked             int32 = 2
)

// Stats types.
const (
	StatsTypeOriginal int32 = 1
	StatsTypeNPVer2   int32 = 2
)

// Node status constants.
const (
	NodeStatusUnknown  int32 = -1 // 0xFFFFFFFF
	NodeStatusRoutable int32 = 1
)

// Contact types.
const (
	CTUDP uint8 = 1
)

// Value Flags (only low byte 0x00..0xFF goes on wire).
const (
	FlagNone            uint16 = 0x0000
	FlagSingleValue     uint16 = 0x0000
	FlagDownloading     uint16 = 0x0001
	FlagSeeding         uint16 = 0x0002
	FlagMultiValue      uint16 = 0x0004
	FlagStats           uint16 = 0x0008
	FlagAnon            uint16 = 0x0010
	FlagPrecious        uint16 = 0x0020
	FlagBridged         uint16 = 0x0040
	FlagPutAndForget    uint16 = 0x0100
	FlagObfuscateLookup uint16 = 0x0200
	FlagLookupForStore  uint16 = 0x0400
	FlagHighPriority    uint16 = 0x0800
)

// Diversification types.
const (
	DTNone      uint8 = 1
	DTFrequency uint8 = 2
	DTSize      uint8 = 3
)

// Default Kademlia and diversification parameters.
const (
	KDefault                  = 20
	BDefault                  = 4
	MaxRepPerNodeDefault      = 5
	SearchConcurrencyDefault  = 5
	LookupConcurrencyDefault  = 10
	CacheAtClosestNDefault    = 1
	DivWidth                  = 10
	DivFragGetSize            = 2
	LocalDivSizeLimit         = 32768
	LocalDivEntriesLimit      = 2048
	LocalDivReadsPerMin       = 30
	MaxTotalDBSize            = 4194304 // 4 MiB
)

// Vivaldi network position types.
const (
	PosTypeNone      uint8 = 0
	PosTypeVivaldiV1 uint8 = 1
	PosTypeVivaldiV2 uint8 = 5
)

// DefaultProtocolVersion returns the default protocol version for a network ID.
func DefaultProtocolVersion(network int32) uint8 {
	if network == NWBiglyBT {
		return ProtocolVersionBiglyBT
	}
	return ProtocolVersionAzMain
}
