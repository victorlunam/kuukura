// Package brand is the single source of the kuukura brand: logo files, illustrations, the icon sprite,
// the five canonical icons and the design tokens. The server embeds them; the web app imports the same
// files through package.json.
package brand

import "embed"

// FS holds assets/, art/, icons/, sprite.svg, tokens.css and tokens.json.
//
//go:embed assets art icons sprite.svg tokens.css tokens.json
var FS embed.FS
