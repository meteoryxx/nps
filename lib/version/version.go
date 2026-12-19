package version

const VERSION = "0.26.23"

// Compulsory minimum version, Minimum downward compatibility to this version
func GetVersion() string {
	return "0.26.0"
}

// MacReportVersion 该版本及以上的客户端会在握手后上报本机MAC地址
const MacReportVersion = "0.26.23"
