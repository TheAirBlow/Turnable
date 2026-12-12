package main

import (
	"bufio"
	"crypto/mlkem"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/spf13/cobra"
	"github.com/theairblow/turnable/pkg/common"
	"github.com/theairblow/turnable/pkg/config"
	"github.com/theairblow/turnable/pkg/config/providers"
)

// configGenerateOptions holds CLI flags for the config generate subcommand
type configGenerateOptions struct {
	configPath string   // server config path
	servers    []string // server IDs to include, all when empty
	userUUID   string   // user UUID
	routeIDs   []string // route IDs to include, all the user can access when empty
	json       bool     // print JSON instead of a URL
}

// configKeygenOptions holds CLI flags for the config keygen subcommand
type configKeygenOptions struct {
	json bool // print JSON
}

// configDirectOptions holds CLI flags for the direct relay config subcommand
type configDirectOptions struct {
	platformId string   // platform ID
	callId     string   // call ID
	gateway    string   // gateway address
	options    []string // extra key=value fields of the platform section
	peers      int      // number of peers
	json       bool     // print JSON instead of a URL
}

// configBootstrapOptions holds CLI flags for the config bootstrap subcommand
type configBootstrapOptions struct {
	output string // output file path
}

// newConfigCommand creates the config cobra command
func newConfigCommand() *cobra.Command {
	root := &cobra.Command{
		Use:   "config",
		Short: "Config generation and management utilities",
	}

	root.AddCommand(newConfigGenerateCommand())
	root.AddCommand(newConfigKeygenCommand())
	root.AddCommand(newConfigDirectCommand())
	root.AddCommand(newConfigBootstrapCommand())
	return root
}

// newConfigGenerateCommand creates the generate config cobra command
func newConfigGenerateCommand() *cobra.Command {
	opts := &configGenerateOptions{}

	cmd := &cobra.Command{
		Use:   "generate <user-uuid> [route-id1 route-id2 ...]",
		Short: "Generates a client config from server config",
		Long:  "Generates a client config for a user covering every server and platform they can access. Without route IDs, every route the user can access is included.",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) < 1 {
				return errors.New("expected at least 1 positional argument: <user-uuid> [route-id1 route-id2 ...]")
			}
			opts.userUUID = args[0]
			opts.routeIDs = args[1:]
			return configMain(opts)
		},
	}

	cmd.Flags().StringVarP(&opts.configPath, "config", "c", "config.json", "server config JSON file path")
	cmd.Flags().StringArrayVarP(&opts.servers, "server", "s", nil, "only include this server (repeatable)")
	cmd.Flags().BoolVarP(&opts.json, "json", "j", false, "output config in json format")
	return cmd
}

// newConfigKeygenCommand creates the config keygen cobra command
func newConfigKeygenCommand() *cobra.Command {
	opts := &configKeygenOptions{}

	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "Generate ML-KEM-768 keys for config",
		RunE: func(cmd *cobra.Command, args []string) error {
			return keygenMain(opts)
		},
	}

	cmd.Flags().BoolVar(&opts.json, "json", false, "print keys as a JSON object")
	return cmd
}

// newConfigDirectCommand creates the direct relay config cobra command
func newConfigDirectCommand() *cobra.Command {
	opts := &configDirectOptions{}

	cmd := &cobra.Command{
		Use:   "direct <platform-id> <call-id> <gateway-addr>",
		Short: "Generates a direct relay connection client config",
		Long:  "Generates a direct relay connection client config. The platform section gets type=turn and the call ID, extra fields can be added with --option.",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) != 3 {
				return errors.New("expected exactly 3 positional arguments: <platform-id> <call-id> <gateway-addr>")
			}
			opts.platformId = args[0]
			opts.callId = args[1]
			opts.gateway = args[2]
			return directConfigMain(opts)
		},
	}

	cmd.Flags().IntVarP(&opts.peers, "peers", "n", 1, "how many peer connections to use")
	cmd.Flags().StringArrayVar(&opts.options, "option", nil, "extra key=value field of the platform section (repeatable)")
	cmd.Flags().BoolVarP(&opts.json, "json", "j", false, "output config in json format")
	return cmd
}

// newConfigBootstrapCommand creates the interactive bootstrap cobra command
func newConfigBootstrapCommand() *cobra.Command {
	opts := &configBootstrapOptions{}

	cmd := &cobra.Command{
		Use:   "bootstrap",
		Short: "Interactively create a server or service config",
		RunE: func(cmd *cobra.Command, args []string) error {
			return bootstrapMain(opts)
		},
	}

	cmd.Flags().StringVarP(&opts.output, "output", "o", "config.json", "output path for the generated config")
	return cmd
}

// configMain runs the config generate command
func configMain(opts *configGenerateOptions) error {
	configData, err := os.ReadFile(opts.configPath)
	if err != nil {
		return fmt.Errorf("failed to read config json file: %w", err)
	}

	serversCfg, err := config.ParseServersConfig(configData)
	if err != nil {
		return fmt.Errorf("failed to parse config json file: %w", err)
	}

	if len(opts.servers) > 0 {
		selected := make(map[string]config.ServerConfig, len(opts.servers))
		for _, id := range opts.servers {
			srv, err := serversCfg.GetServerConfig(id)
			if err != nil {
				return err
			}
			selected[id] = *srv
		}
		serversCfg.Servers = selected
	}

	provs := make(map[string]providers.Provider)
	for id, srv := range serversCfg.Servers {
		if err := srv.Validate(); err != nil {
			return fmt.Errorf("failed to validate server config for %s: %w", id, err)
		}

		if _, loaded := provs[srv.Provider]; loaded {
			continue
		}

		provider, err := serversCfg.GetProvider(srv.Provider)
		if err != nil {
			return fmt.Errorf("failed to get provider for %s: %w", srv.Provider, err)
		}
		defer provider.Stop()

		if err := provider.Update(serversCfg.Providers[srv.Provider]); err != nil {
			return fmt.Errorf("failed to configure provider for %s: %w", srv.Provider, err)
		}

		provs[srv.Provider] = provider
	}

	clientCfg, err := serversCfg.GenerateClientConfig(provs, opts.userUUID, opts.routeIDs)
	if err != nil {
		return fmt.Errorf("failed to generate client config: %w", err)
	}

	return printClientConfig(clientCfg, opts.json)
}

// printClientConfig prints a client config as JSON or a URL
func printClientConfig(cfg *config.ClientConfig, asJSON bool) error {
	if asJSON {
		out, err := cfg.ToJSON(false)
		if err != nil {
			return err
		}
		fmt.Println(string(out))
		return nil
	}

	out, err := cfg.ToURL()
	if err != nil {
		return err
	}
	fmt.Println(out)
	return nil
}

// serverMain runs the keygen command
func keygenMain(opts *configKeygenOptions) error {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return err
	}

	priv := base64.StdEncoding.EncodeToString(dk.Bytes())
	pub := base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes())

	if opts.json {
		payload := map[string]string{
			"priv_key": priv,
			"pub_key":  pub,
		}
		out, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		fmt.Println(string(out))
		return nil
	}

	fmt.Printf("priv_key=%s\n", priv)
	fmt.Printf("pub_key=%s\n", pub)
	return nil
}

// platformNamespace returns the section namespace a platform's options live under
func platformNamespace(platformID string) (string, error) {
	handler, err := common.PlatformsHolder.GetAny(platformID)
	if err != nil {
		return "", fmt.Errorf("invalid platform id: %s", platformID)
	}

	configurer, ok := handler.(config.PlatformConfigurer)
	if !ok {
		return "", fmt.Errorf("platform %s has no configurable section", platformID)
	}

	return configurer.Namespace(), nil
}

// directConfigMain runs the direct relay config command
func directConfigMain(opts *configDirectOptions) error {
	namespace, err := platformNamespace(opts.platformId)
	if err != nil {
		return err
	}

	section := map[string]any{"type": "turn", "call_id": opts.callId}
	for _, opt := range opts.options {
		key, value, ok := strings.Cut(opt, "=")
		if !ok {
			return fmt.Errorf("%q is not key=value", opt)
		}
		section[key] = value
	}

	entry := config.PlatformEntry{Platform: opts.platformId, Sections: config.Sections{}}
	for ns, v := range map[string]any{namespace: section, "turn": config.TurnSection{Peers: opts.peers}} {
		raw, err := json.Marshal(v)
		if err != nil {
			return err
		}
		entry.Sections[ns] = raw
	}

	directPlatforms := config.NewPlatformMap()
	directPlatforms.Set("direct", entry)

	clientCfg := &config.ClientConfig{
		Type: config.TypeDirect,
		Servers: map[string]config.ClientServer{
			"direct": {Platforms: directPlatforms, Gateway: opts.gateway},
		},
		UUID:   config.DirectUserUUID,
		Routes: map[string]config.ClientRoute{"direct": {Socket: "udp", Transport: "none"}},
	}

	if err := clientCfg.Validate(); err != nil {
		return fmt.Errorf("failed to validate client config: %w", err)
	}

	return printClientConfig(clientCfg, opts.json)
}

// prompt asks msg and returns the answer, or def when empty
func prompt(r *bufio.Reader, msg, def string) string {
	if def != "" {
		fmt.Printf("%s [%s]: ", msg, def)
	} else {
		fmt.Printf("%s: ", msg)
	}
	line, _ := r.ReadString('\n')
	line = strings.TrimSpace(line)
	if line == "" {
		return def
	}
	return line
}

// promptRequired asks msg until a non-empty answer is given
func promptRequired(r *bufio.Reader, msg string) string {
	for {
		v := prompt(r, msg, "")
		if v != "" {
			return v
		}
		fmt.Println("* this field is required, please enter a value")
	}
}

// promptChoice asks msg until one of choices is given, defaulting to def
func promptChoice(r *bufio.Reader, msg string, choices []string, def string) string {
	joined := strings.Join(choices, "/")
	for {
		fmt.Printf("%s (%s) [%s]: ", msg, joined, def)
		line, _ := r.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			return def
		}
		for _, c := range choices {
			if strings.EqualFold(line, c) {
				return strings.ToLower(c)
			}
		}
		fmt.Printf("* invalid choice, pick one of %s\n", joined)
	}
}

// promptInt asks msg until an integer is given, defaulting to def
func promptInt(r *bufio.Reader, msg string, def int) int {
	for {
		raw := prompt(r, msg, strconv.Itoa(def))
		v, err := strconv.Atoi(raw)
		if err == nil && v > 0 {
			return v
		}
		fmt.Println("* please enter a positive integer")
	}
}

// promptIntAtLeast asks msg until an integer of at least min is given
func promptIntAtLeast(r *bufio.Reader, msg string, def, min int) int {
	for {
		raw := prompt(r, msg, strconv.Itoa(def))
		v, err := strconv.Atoi(raw)
		if err == nil && v >= min {
			return v
		}
		fmt.Printf("* please enter an integer >= %d\n", min)
	}
}

// promptIP asks msg until a valid IP address is given
func promptIP(r *bufio.Reader, msg string) string {
	for {
		v := promptRequired(r, msg)
		if net.ParseIP(v) != nil {
			return v
		}
		fmt.Println("* invalid IP address, try again")
	}
}

// promptPort asks msg until a valid port is given, defaulting to def
func promptPort(r *bufio.Reader, msg string, def int) int {
	for {
		v := promptInt(r, msg, def)
		if v >= 1 && v <= 65535 {
			return v
		}
		fmt.Println("* port must be between 1 and 65535")
	}
}

// bootstrapMain runs the bootstrap config command
func bootstrapMain(opts *configBootstrapOptions) error {
	r := bufio.NewReader(os.Stdin)
	kind := promptChoice(r, "Config type", []string{"server", "service"}, "server")

	if kind == "service" {
		return bootstrapServiceMain(opts)
	}

	return bootstrapServerMain(opts)
}

// bootstrapServerMain runs the interactive server config wizard
func bootstrapServerMain(opts *configBootstrapOptions) error {
	r := bufio.NewReader(os.Stdin)

	fmt.Println("=== PROVIDER CONFIGURATION ===")
	providerConfigs := make(map[string]map[string]any)
	var providerIDs []string

	fmt.Println()
	firstProviderID, firstProviderCfg, err := configureProvider(r, 1)
	if err != nil {
		return err
	}
	providerConfigs[firstProviderID] = firstProviderCfg
	providerIDs = append(providerIDs, firstProviderID)
	fmt.Printf("* Provider %q configured\n", firstProviderID)

	addProviderStr := promptChoice(r, "Add another provider?", []string{"yes", "no"}, "no")
	providerCount := 2
	for addProviderStr == "yes" {
		fmt.Println()
		providerID, providerCfg, err := configureProvider(r, providerCount)
		if err != nil {
			return err
		}
		providerConfigs[providerID] = providerCfg
		providerIDs = append(providerIDs, providerID)
		fmt.Printf("* Provider %q configured\n", providerID)

		addProviderStr = promptChoice(r, "Add another provider?", []string{"yes", "no"}, "no")
		providerCount++
	}

	fmt.Println()
	fmt.Println("=== SERVER CONFIGURATION ===")
	servers := make(map[string]map[string]any)
	var serverIDs []string

	fmt.Println()
	fmt.Printf("Available providers: %s\n", strings.Join(providerIDs, ", "))
	firstServerID, firstServerCfg, err := configureRelayServer(r, providerIDs, 1)
	if err != nil {
		return err
	}
	servers[firstServerID] = firstServerCfg
	serverIDs = append(serverIDs, firstServerID)
	fmt.Printf("* Server %q configured\n", firstServerID)

	addServerStr := promptChoice(r, "Add another server?", []string{"yes", "no"}, "no")
	serverCount := 2
	for addServerStr == "yes" {
		fmt.Println()
		fmt.Printf("Available providers: %s\n", strings.Join(providerIDs, ", "))
		serverID, serverCfg, err := configureRelayServer(r, providerIDs, serverCount)
		if err != nil {
			return err
		}
		servers[serverID] = serverCfg
		serverIDs = append(serverIDs, serverID)
		fmt.Printf("* Server %q configured\n", serverID)

		addServerStr = promptChoice(r, "Add another server?", []string{"yes", "no"}, "no")
		serverCount++
	}

	serversConfig := map[string]any{
		"servers":   servers,
		"providers": providerConfigs,
	}

	outJSON, err := json.MarshalIndent(serversConfig, "", "  ")
	if err != nil {
		return fmt.Errorf("serialize config: %w", err)
	}

	if err := os.WriteFile(opts.output, outJSON, 0o640); err != nil {
		return fmt.Errorf("write config: %w", err)
	}

	fmt.Println()
	fmt.Printf("* Configuration written to %s\n", opts.output)

	return nil
}

// configureProvider prompts the user to configure a provider and returns its ID and config
func configureProvider(r *bufio.Reader, index int) (string, map[string]any, error) {
	fmt.Printf("--- Provider #%d ---\n", index)
	providerType := promptChoice(r, "Provider type", []string{"raw", "json"}, "raw")
	providerID := prompt(r, "Provider ID", fmt.Sprintf("provider_%d", index))

	if providerType == "json" {
		jsonPath := prompt(r, "Path to provider JSON file", "provider.json")
		return providerID, map[string]any{"type": "json", "path": jsonPath}, nil
	}

	fmt.Println()
	addRouteStr := promptChoice(r, "Add a route now?", []string{"yes", "no"}, "yes")

	routes := map[string]providers.Route{}
	for addRouteStr == "yes" {
		fmt.Println()
		routeID := promptRequired(r, "Route ID")
		address := promptIP(r, "Destination IP address")
		port := promptPort(r, "Destination port", 51820)
		socket := promptChoice(r, "Socket type", []string{"udp", "tcp"}, "udp")

		transports := append([]string{"mpath"}, common.TransportsHolder.List()...)
		transport := promptChoice(r, "Transport", transports, "mpath")
		if transport == "mpath" {
			transport = ""
		}

		portHint := promptIntAtLeast(r, "Local port suggested to clients (0 = none)", 0, 0)
		public := promptChoice(r, "Available to every user?", []string{"yes", "no"}, "no") == "yes"
		displayName := prompt(r, "Display name for generated client configs", routeID)

		routes[routeID] = providers.Route{
			Target:    net.JoinHostPort(address, strconv.Itoa(port)),
			Socket:    socket,
			Transport: transport,
			PortHint:  portHint,
			Name:      providers.Name{Singular: displayName},
			Public:    public,
		}

		fmt.Printf("* Route %q added\n\n", routeID)
		addRouteStr = promptChoice(r, "Add another route?", []string{"yes", "no"}, "no")
	}

	fmt.Println()
	addUserStr := promptChoice(r, "Add a user now?", []string{"yes", "no"}, "yes")

	var routeIDs []string
	for id := range routes {
		routeIDs = append(routeIDs, id)
	}
	sort.Strings(routeIDs)

	users := map[string]providers.User{}
	for addUserStr == "yes" {
		fmt.Println()

		var userUUID string
		for {
			userUUID = prompt(r, "User UUID (leave empty to auto-generate)", "")
			if userUUID == "" {
				userUUID = uuid.New().String()
				fmt.Printf("* Auto-generated UUID: %s\n\n", userUUID)
			} else if _, err := uuid.Parse(userUUID); err != nil {
				fmt.Println("* Invalid UUID")
				continue
			}

			break
		}

		fmt.Printf("Available routes: %s\n", strings.Join(routeIDs, ", "))
		allowedRaw := prompt(r, "Allowed routes (comma-separated, empty = all)", "")

		var allowedRoutes []string
		if strings.TrimSpace(allowedRaw) == "" {
			allowedRoutes = append([]string(nil), routeIDs...)
		} else {
			for _, rid := range strings.Split(allowedRaw, ",") {
				if rid = strings.TrimSpace(rid); rid != "" {
					allowedRoutes = append(allowedRoutes, rid)
				}
			}
		}

		users[userUUID] = providers.User{Routes: providers.Access{Allowed: allowedRoutes}}

		fmt.Printf("* User %s added\n\n", userUUID)
		addUserStr = promptChoice(r, "Add another user?", []string{"yes", "no"}, "no")
	}

	return providerID, map[string]any{"type": "raw", "routes": routes, "users": users}, nil
}

// configurePlatform prompts the user to configure one platform entry of a server
func configurePlatform(r *bufio.Reader, index int) (string, config.PlatformEntry, error) {
	fmt.Printf("--- Platform #%d ---\n", index)

	platforms := common.PlatformsHolder.List()
	fmt.Printf("Available platforms: %s\n", strings.Join(platforms, ", "))
	platformID := promptChoice(r, "Platform ID", platforms, platforms[0])
	entryID := prompt(r, "Platform entry ID", fmt.Sprintf("%s-%d", strings.Split(platformID, ".")[0], index))

	namespace, err := platformNamespace(platformID)
	if err != nil {
		return "", config.PlatformEntry{}, err
	}

	section := map[string]any{
		"type":    promptChoice(r, "Call mode", []string{"turn", "sfu"}, "turn"),
		"call_id": promptRequired(r, "Call ID"),
	}

	entry := config.PlatformEntry{
		Platform:   platformID,
		Public:     promptChoice(r, "Available to every user?", []string{"yes", "no"}, "yes") == "yes",
		Encryption: promptChoice(r, "Encryption mode for legacy transports", []string{"handshake", "full"}, "handshake"),
		Name:       prompt(r, "Display name for generated client configs", entryID),
		Sections:   config.Sections{},
	}

	sections := map[string]any{namespace: section}
	if peers := promptInt(r, "Peer connections per session", 1); peers > 1 {
		sections["turn"] = config.TurnSection{Peers: peers}
	}

	for ns, v := range sections {
		raw, err := json.Marshal(v)
		if err != nil {
			return "", entry, err
		}
		entry.Sections[ns] = raw
	}

	return entryID, entry, nil
}

// configureRelayServer prompts the user to configure a relay server and returns its ID and config
func configureRelayServer(r *bufio.Reader, providerIDs []string, index int) (string, map[string]any, error) {
	fmt.Printf("--- Relay Server #%d ---\n", index)
	serverID := prompt(r, "Server ID", fmt.Sprintf("server_%d", index))

	entries := config.NewPlatformMap()
	for i := 1; ; i++ {
		fmt.Println()
		entryID, entry, err := configurePlatform(r, i)
		if err != nil {
			return "", nil, err
		}
		entries.Set(entryID, entry)
		fmt.Printf("* Platform %q added\n\n", entryID)

		if promptChoice(r, "Add another platform?", []string{"yes", "no"}, "no") != "yes" {
			break
		}
	}

	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return "", nil, fmt.Errorf("keygen: %w", err)
	}
	privKey := base64.StdEncoding.EncodeToString(dk.Bytes())
	pubKey := base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes())

	fmt.Println()
	gateway := promptIP(r, "Server public IP (gateway)")
	listenPort := promptPort(r, "Server UDP listen port", 56000)
	listenAddr := net.JoinHostPort("0.0.0.0", strconv.Itoa(listenPort))

	protos := common.ProtocolsHolder.List()
	if len(protos) == 0 {
		protos = []string{"none"}
	}
	proto := promptChoice(r, "Protocol", protos, "none")
	cloak := prompt(r, "Cloak method (leave empty for none)", "")

	fmt.Println()
	providerID := promptChoice(r, "Provider to use", providerIDs, providerIDs[0])
	public := promptChoice(r, "Available to every user?", []string{"yes", "no"}, "yes") == "yes"

	serverCfg := map[string]any{
		"type":        "relay",
		"provider":    providerID,
		"public":      public,
		"platforms":   entries,
		"pub_key":     pubKey,
		"priv_key":    privKey,
		"proto":       proto,
		"cloak":       cloak,
		"gateway":     gateway,
		"listen_addr": listenAddr,
	}

	return serverID, serverCfg, nil
}

// bootstrapServiceMain runs the interactive service config wizard
func bootstrapServiceMain(opts *configBootstrapOptions) error {
	r := bufio.NewReader(os.Stdin)

	listenMode := promptChoice(r, "Service listener", []string{"unix", "tcp", "both"}, "unix")

	serviceCfg := config.ServiceConfig{}

	if listenMode == "unix" || listenMode == "both" {
		serviceCfg.UnixSocket = prompt(r, "Unix socket path", "/tmp/turnable.sock")
	}

	if listenMode == "tcp" || listenMode == "both" {
		listenIP := prompt(r, "Service TCP listen IP", "127.0.0.1")
		listenPort := promptPort(r, "Service TCP port", 45678)
		serviceCfg.ListenAddr = net.JoinHostPort(listenIP, strconv.Itoa(listenPort))
	}

	serviceCfg.PersistDir = prompt(r, "Persist dir (empty = disabled)", "")

	enableAuth := promptChoice(r, "Enable authentication?", []string{"yes", "no"}, "yes") == "yes"
	if enableAuth {
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return fmt.Errorf("keygen: %w", err)
		}

		serviceCfg.PrivKey = base64.StdEncoding.EncodeToString(dk.Bytes())
		serviceCfg.PubKey = base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes())

		fmt.Println("* Service server keypair:")
		fmt.Printf("* pub_key=%s\n", serviceCfg.PubKey)
		fmt.Printf("* priv_key=%s\n", serviceCfg.PrivKey)

		userCount := promptIntAtLeast(r, "How many service users to generate?", 0, 0)
		for i := 1; i <= userCount; i++ {
			userDK, err := mlkem.GenerateKey768()
			if err != nil {
				return fmt.Errorf("user keygen %d: %w", i, err)
			}

			userPriv := base64.StdEncoding.EncodeToString(userDK.Bytes())
			userPub := base64.StdEncoding.EncodeToString(userDK.EncapsulationKey().Bytes())

			serviceCfg.AllowedKeys = append(serviceCfg.AllowedKeys, userPub)

			fmt.Println()
			fmt.Printf("* User %d keypair:\n", i)
			fmt.Printf("  pub_key=%s\n", userPub)
			fmt.Printf("  priv_key=%s\n", userPriv)
		}
	}

	if err := serviceCfg.Validate(); err != nil {
		return fmt.Errorf("generated service config failed validation: %w", err)
	}

	outJSON, err := serviceCfg.ToJSON(true)
	if err != nil {
		return fmt.Errorf("serialize service config: %w", err)
	}

	outPath := opts.output
	if outPath == "config.json" {
		outPath = "service.json"
	}

	if err := os.WriteFile(outPath, []byte(outJSON), 0o640); err != nil {
		return fmt.Errorf("write config: %w", err)
	}

	fmt.Println()
	fmt.Printf("* Service config written to %s\n", outPath)

	return nil
}
