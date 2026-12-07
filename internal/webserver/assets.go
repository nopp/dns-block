package webserver

import _ "embed"

//go:embed assets/index.html
var webUIHTML []byte

//go:embed assets/logo-full.png
var logoFullPNG []byte

//go:embed assets/logo-icon.png
var logoIconPNG []byte
