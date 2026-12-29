package sfu

// request is the platform handshake a client sends through the buffer call or external signaling
type request struct {
	Calls int `json:"calls"` // Calls the client wants to join
}

// response is the server's answer to a request
type response struct {
	Links []string `json:"links"` // Join links of the calls prepared for the client
}
