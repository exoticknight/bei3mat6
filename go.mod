module bei3mat6.mygo

go 1.27.3

require (
	github.com/egoist/mygo v0.8.3
	github.com/pquerna/otp v1.5.0
	github.com/tobischo/gokeepasslib/v3 v3.7.1
	golang.org/x/crypto v0.58.0
	golang.org/x/image v0.46.0
	golang.org/x/sys v0.49.0
	golang.org/x/text v0.43.0
)

require (
	github.com/boombuler/barcode v1.0.1-0.20190219062509-6c824513bacc // indirect
	github.com/ebitengine/purego v0.11.1 // indirect
	github.com/go-text/typesetting v0.3.5 // indirect
	github.com/tobischo/argon2 v0.2.0 // indirect
	golang.org/x/net v0.60.0 // indirect
)

replace (
	github.com/egoist/mygo => ./third_party/mygo
	github.com/tobischo/gokeepasslib/v3 => ./third_party/gokeepasslib
)
