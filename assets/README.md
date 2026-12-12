# Rebrew Espresso

[Preview the assets locally](index.html) · [Cartoon and Blender promos](../promo/README.md)

Use the Doberman and machine together for the main illustration. Keep the green hopper, coffee stream and cup visible. Use the compact machine mark with the 0x cup when the illustration would be smaller than 180 pixels wide.

| Placement | File |
|---|---|
| README or masthead | illustrated-logo-light.png or illustrated-logo-dark.png |
| Compact header | logo-light.svg or logo-dark.svg |
| Standalone machine | mark.svg |
| Linux, Windows, macOS | icon.png, icon.ico, icon.icns |
| Profile and mobile | web/icon-512.png, web/apple-touch-icon.png |
| Wide banner | banner-light.png or banner-dark.png, 1500 × 500 |
| Link preview | social-light.png or social-dark.png, 1200 × 630 |

Light and dark refer to the background. Leave at least one capital R stroke of clear space. Keep the wordmark proportions and capitalization. The lettering is outlined URW Bookman Demi. The detailed mascot is a transparent PNG. The compact logos, wordmarks and machine mark are vector artwork.

Use espresso #251814 and cream #FFF4DF for backgrounds, brass #FFC15B and copper #DF7426 for the machine, and mint #40E89C for the hopper.

## Web

Copy the contents of web/ to the site root. Add these tags inside the document head.

```html
<link rel="icon" href="/favicon.ico" sizes="any">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<link rel="manifest" href="/site.webmanifest">
<meta name="theme-color" content="#251814">
```
