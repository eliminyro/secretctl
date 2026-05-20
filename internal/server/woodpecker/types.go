package woodpecker

// Request is the Woodpecker → secretctl payload for the secret extension.
// netrc is intentionally omitted; secretctl never enables the netrc feature.
type Request struct {
	Repo     Repo     `json:"repo"`
	Pipeline Pipeline `json:"pipeline"`
}

type Repo struct {
	Owner string `json:"owner"`
	Name  string `json:"name"`
}

type Pipeline struct {
	Event string `json:"event"`
}

// Response is the secretctl → Woodpecker payload.
type Response struct {
	Secrets []Secret `json:"secrets"`
}

// Secret is one secret entry returned to Woodpecker.
// Images/Events default to empty slices — Woodpecker interprets as "match any".
type Secret struct {
	Name   string   `json:"name"`
	Value  string   `json:"value"`
	Images []string `json:"images"`
	Events []string `json:"events"`
}
