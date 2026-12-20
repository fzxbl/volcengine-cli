module github.com/volcengine/volcengine-cli

go 1.25.0

require (
	github.com/ThinkInAIXYZ/go-mcp v0.2.29
	github.com/alicebob/miniredis/v2 v2.30.5
	github.com/chzyer/readline v0.0.0-20180603132655-2972be24d48e
	github.com/fzxbl/mcp-toolify v0.17.0
	github.com/golang-jwt/jwt/v5 v5.3.1
	github.com/google/uuid v1.6.0
	github.com/jmespath/go-jmespath v0.4.0
	github.com/manifoldco/promptui v0.9.0
	github.com/mattn/go-runewidth v0.0.13
	github.com/modelcontextprotocol/go-sdk v1.9.1
	github.com/redis/go-redis/v9 v9.0.5
	github.com/rivo/uniseg v0.2.0
	github.com/spf13/cobra v1.6.1
	github.com/spf13/pflag v1.0.5
	github.com/volcengine/volcengine-go-sdk v1.2.46
	golang.org/x/net v0.17.0
	golang.org/x/sys v0.41.0
	gopkg.in/yaml.v3 v3.0.1
)

require (
	github.com/alicebob/gopher-json v0.0.0-20200520072559-a9ecdc9d1d3a // indirect
	github.com/cespare/xxhash/v2 v2.2.0 // indirect
	github.com/dgryski/go-rendezvous v0.0.0-20200823014737-9f7001d12a5f // indirect
	github.com/google/jsonschema-go v0.4.3 // indirect
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
	github.com/orcaman/concurrent-map/v2 v2.0.1 // indirect
	github.com/segmentio/asm v1.1.3 // indirect
	github.com/segmentio/encoding v0.5.4 // indirect
	github.com/tidwall/gjson v1.18.0 // indirect
	github.com/tidwall/match v1.1.1 // indirect
	github.com/tidwall/pretty v1.2.0 // indirect
	github.com/volcengine/volc-sdk-golang v1.0.23 // indirect
	github.com/yosida95/uritemplate/v3 v3.0.2 // indirect
	github.com/yuin/gopher-lua v1.1.0 // indirect
	golang.org/x/oauth2 v0.35.0 // indirect
	golang.org/x/sync v0.20.0 // indirect
	golang.org/x/time v0.15.0 // indirect
	gopkg.in/yaml.v2 v2.2.8 // indirect
)

replace github.com/fzxbl/mcp-toolify v0.17.0 => ./third_party/mcp-toolify
