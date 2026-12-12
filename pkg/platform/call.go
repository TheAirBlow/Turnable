package platform

// PeerInfo represents a currently known participant/peer snapshot
type PeerInfo struct {
	ID         string // Platform-local participant identifier.
	PeerID     string // Platform-specific transport/signaling peer identifier.
	ExternalID string // External user identifier exposed by the platform.
	Name       string // Resolved display name, when available.
}

// MediaKind represents the generic kind of remote media section
type MediaKind string

const (
	MediaKindUnknown     MediaKind = "unknown"     // Media section kind is unknown.
	MediaKindAudio       MediaKind = "audio"       // RTP audio media section.
	MediaKindVideo       MediaKind = "video"       // RTP video media section.
	MediaKindApplication MediaKind = "application" // Non-RTP application/data media section.
)

// MediaDirection represents the direction advertised for a remote media section
type MediaDirection string

const (
	MediaDirectionUnknown  MediaDirection = "unknown"  // Media direction is unknown.
	MediaDirectionSendOnly MediaDirection = "sendonly" // Remote side sends on this section.
	MediaDirectionRecvOnly MediaDirection = "recvonly" // Remote side receives on this section.
	MediaDirectionSendRecv MediaDirection = "sendrecv" // Both sides may send and receive.
	MediaDirectionInactive MediaDirection = "inactive" // Media section is inactive.
)

// RemoteMediaTrack describes one remote media section from the latest offer
type RemoteMediaTrack struct {
	Index     int            // Zero-based media section index in SDP order
	MID       string         // MID of the media section
	Kind      MediaKind      // Media kind
	Direction MediaDirection // Offered direction of the media section
	StreamID  string         // Stream identifier from msid, when present
	TrackID   string         // Track identifier from msid, when present
	SourceIDs []string       // SSRC-like source identifiers exposed by signaling
}

// RemoteMediaInfo describes the latest remote media topology exposed by signaling
type RemoteMediaInfo struct {
	BundleMIDs             []string           // Media section order advertised in the BUNDLE group
	Tracks                 []RemoteMediaTrack // Parsed media sections in the same order as the offer
	OfferedVideoTrackSlots int                // Count of remote sendonly video slots in the current offer
}

// EventType represents a signaling event
type EventType int

const (
	EventRemoteMediaUpdated  EventType = iota // Remote media description was updated
	EventParticipantsChanged                  // Someone joined or left
	EventCallEnded                            // The session is closed
	// TODO: migrate to EventTurnAuthUpdated later
)

// Event represents a signaling event with arbitrary data
type Event struct {
	Type     EventType         // event type
	Payload  any               // event payload
	Metadata map[string]string // extra string details
}
