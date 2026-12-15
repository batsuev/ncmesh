module ncmesh

go 1.26.0

replace github.com/norma-core/ncmesh/src/shared/meshgo => ./src/shared/meshgo

require github.com/norma-core/ncmesh/src/shared/meshgo v0.0.0

require (
	github.com/cloudflare/circl v1.6.5 // indirect
	github.com/norma-core/norma-core/shared/gremlin_go v0.0.0-20261203160728-78dd9f3774f1 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)
