package engine

// Pinned release assets of the clux-managed engine (macOS only). Each was
// at least two weeks old when pinned, and each SHA-256 was checked against
// two sources: the project's own checksum file (colima's *.sha256sum,
// lima's SHA256SUMS, docker's *.tgz.sha256) and GitHub's asset digest or a
// local download. Bump a version together with both of its hashes; the
// install dir name (installKey) changes with them, so an upgrade lands next
// to the old binaries and the VM (vm/) is kept.
const (
	colimaVersion = "0.10.3"
	limaVersion   = "2.3.0"
	dockerVersion = "29.10.0"
)

// installKey names the versioned dir under Root.
const installKey = "colima-" + colimaVersion + "_lima-" + limaVersion + "_docker-" + dockerVersion

type assetKind int

const (
	assetBinary     assetKind = iota // a bare executable, saved as bin/<dest>
	assetLimaTar                     // lima-*.tar.gz: bin/, libexec/, share/ into lima/
	assetDockerTgz                   // docker-*.tgz: only docker/docker, as bin/docker
	maxAssetBytes   = 256 << 20
	maxExtractBytes = 1 << 30
)

type asset struct {
	name   string // for progress lines, e.g. "Lima 2.3.0"
	url    string
	sha256 string
	mb     int // rough download size, for the announcement
	kind   assetKind
	dest   string // assetBinary only
}

// pinnedAssets by GOARCH (of the machine, not of a translated process).
var pinnedAssets = map[string][]asset{
	"arm64": {
		{
			name:   "Colima " + colimaVersion,
			url:    "https://github.com/abiosoft/colima/releases/download/v" + colimaVersion + "/colima-Darwin-arm64",
			sha256: "980ad8bf61a4ca370243f4cb41401a61276dcd2c2502bee7b9b86f9250169f34",
			mb:     16, kind: assetBinary, dest: "colima",
		},
		{
			name:   "Lima " + limaVersion,
			url:    "https://github.com/lima-vm/lima/releases/download/v" + limaVersion + "/lima-" + limaVersion + "-Darwin-arm64.tar.gz",
			sha256: "b7af444bd8f91d3c307477e562f2cf3bd7595d62b9429185e4fa841563578cfc",
			mb:     50, kind: assetLimaTar,
		},
		{
			name:   "Docker CLI " + dockerVersion,
			url:    "https://download.docker.com/mac/static/stable/aarch64/docker-" + dockerVersion + ".tgz",
			sha256: "84025e01f7716eb8bd1064c49a9d2b3a38547fa963983e81017c73ee8c5d540b",
			mb:     11, kind: assetDockerTgz,
		},
	},
	"amd64": {
		{
			name:   "Colima " + colimaVersion,
			url:    "https://github.com/abiosoft/colima/releases/download/v" + colimaVersion + "/colima-Darwin-x86_64",
			sha256: "3082737fe8a98afda11cba7d9a20b6e56fe80c6153464beda04bec630758770b",
			mb:     16, kind: assetBinary, dest: "colima",
		},
		{
			name:   "Lima " + limaVersion,
			url:    "https://github.com/lima-vm/lima/releases/download/v" + limaVersion + "/lima-" + limaVersion + "-Darwin-x86_64.tar.gz",
			sha256: "d58bc7d6b8158d638720d8c8fdb17eb58527dfead6a29a5b60f48a35ee4a65a6",
			mb:     38, kind: assetLimaTar,
		},
		{
			name:   "Docker CLI " + dockerVersion,
			url:    "https://download.docker.com/mac/static/stable/x86_64/docker-" + dockerVersion + ".tgz",
			sha256: "18fd600a2fc0bc2e62f34f66b0fd717dc2a774aa533bf3cef98011b9d37e0459",
			mb:     11, kind: assetDockerTgz,
		},
	},
}
