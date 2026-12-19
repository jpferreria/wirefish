#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SRC_IMAGE="${1:-$ROOT_DIR/Assets/AppIconSource.jpg}"

if [[ ! -f "$SRC_IMAGE" ]]; then
  echo "Error: Source image not found at $SRC_IMAGE" >&2
  exit 1
fi

if [[ -z "${SDKROOT:-}" ]] && [[ ! -d "/Applications/Xcode.app" ]] && [[ -d "/Library/Developer/CommandLineTools/SDKs/MacOSX26.5.sdk" ]]; then
  export SDKROOT="/Library/Developer/CommandLineTools/SDKs/MacOSX26.5.sdk"
fi

ASSETS_DIR="$ROOT_DIR/Assets"
APP_RES_DIR="$ROOT_DIR/Sources/Wirefish/Resources"
DOCS_DIR="$ROOT_DIR/docs"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

mkdir -p "$ASSETS_DIR" "$APP_RES_DIR" "$DOCS_DIR"

SWIFT_HELPER="$TMP_DIR/render_icon.swift"
cat > "$SWIFT_HELPER" <<'SWIFT'
import AppKit
import CoreGraphics
import Foundation

let args = CommandLine.arguments
guard args.count >= 3 else {
    fputs("Usage: render_icon.swift <srcImage> <out1024Png> [insetPx]\n", stderr)
    exit(1)
}

let srcURL = URL(fileURLWithPath: args[1])
let outURL = URL(fileURLWithPath: args[2])
let extraInset = args.count >= 4 ? (Double(args[3]) ?? 0.0) : 0.0

guard let image = NSImage(contentsOf: srcURL),
      let cgImage = image.cgImage(forProposedRect: nil, context: nil, hints: nil) else {
    fputs("Error: Could not load source image.\n", stderr)
    exit(1)
}

let width = cgImage.width
let height = cgImage.height

// Render into known RGBA8 buffer to detect the inner squircle border.
let colorSpace = CGColorSpaceCreateDeviceRGB()
var raw = [UInt8](repeating: 255, count: width * height * 4)
guard let probeCtx = CGContext(
    data: &raw,
    width: width,
    height: height,
    bitsPerComponent: 8,
    bytesPerRow: width * 4,
    space: colorSpace,
    bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
) else {
    fputs("Error: Could not allocate probe context.\n", stderr)
    exit(1)
}
probeCtx.draw(cgImage, in: CGRect(x: 0, y: 0, width: width, height: height))

func pixelLum(_ x: Int, _ y: Int) -> Double {
    let idx = (y * width + x) * 4
    return (Double(raw[idx]) + Double(raw[idx + 1]) + Double(raw[idx + 2])) / 3.0
}

func isBackdrop(_ x: Int, _ y: Int) -> Bool {
    // Compare to corner background pixel; allow slight shading variation.
    let lum = pixelLum(x, y)
    let idx = (y * width + x) * 4
    let r = Double(raw[idx]), g = Double(raw[idx + 1]), b = Double(raw[idx + 2])
    let maxDiff = max(abs(r - g), abs(g - b), abs(r - b))
    return lum > 240 && maxDiff < 10
}

let midX = width / 2
let midY = height / 2

var minX = 0
while minX < midX && isBackdrop(minX, midY) { minX += 1 }
var minY = 0
while minY < midY && isBackdrop(midX, minY) { minY += 1 }

// Centered squircle tiles cast drop shadows on bottom/right; use symmetric bounds from top/left.
let maxX = width - 1 - minX
let maxY = height - 1 - minY

// Make crop slightly inset so no soft outer drop shadow / white halo leaks into the squircle.
let cropX = CGFloat(minX) + CGFloat(extraInset)
let cropY = CGFloat(minY) + CGFloat(extraInset)
let cropW = CGFloat(maxX - minX + 1) - CGFloat(extraInset * 2)
let cropH = CGFloat(maxY - minY + 1) - CGFloat(extraInset * 2)
let cropRect = CGRect(x: cropX, y: cropY, width: cropW, height: cropH)
print("Detected squircle bounds: (\(minX), \(minY)) -> (\(maxX), \(maxY)); cropping \(cropRect)")

guard let cropped = cgImage.cropping(to: cropRect) else {
    fputs("Error: Cropping failed.\n", stderr)
    exit(1)
}

// Render transparent 1024x1024 macOS HIG icon (824x824 squircle centered at 100,100).
let outSize = 1024
guard let outCtx = CGContext(
    data: nil,
    width: outSize,
    height: outSize,
    bitsPerComponent: 8,
    bytesPerRow: outSize * 4,
    space: colorSpace,
    bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
) else {
    fputs("Error: Could not allocate output context.\n", stderr)
    exit(1)
}

outCtx.clear(CGRect(x: 0, y: 0, width: outSize, height: outSize))
outCtx.interpolationQuality = .high

let tileRect = CGRect(x: 100, y: 100, width: 824, height: 824)
let cornerRadius: CGFloat = 185
let squirclePath = CGPath(roundedRect: tileRect, cornerWidth: cornerRadius, cornerHeight: cornerRadius, transform: nil)

// Subtle macOS drop shadow under the squircle tile.
outCtx.saveGState()
outCtx.setShadow(offset: CGSize(width: 0, height: -10), blur: 22, color: CGColor(red: 0, green: 0, blue: 0, alpha: 0.22))
outCtx.addPath(squirclePath)
outCtx.setFillColor(CGColor(red: 1, green: 1, blue: 1, alpha: 1))
outCtx.fillPath()
outCtx.restoreGState()

// Clip to squircle and draw cropped artwork.
outCtx.saveGState()
outCtx.addPath(squirclePath)
outCtx.clip()
outCtx.draw(cropped, in: tileRect)
outCtx.restoreGState()

guard let resultCG = outCtx.makeImage() else {
    fputs("Error: Could not create output CGImage.\n", stderr)
    exit(1)
}

let rep = NSBitmapImageRep(cgImage: resultCG)
guard let pngData = rep.representation(using: .png, properties: [:]) else {
    fputs("Error: Could not encode PNG.\n", stderr)
    exit(1)
}
try pngData.write(to: outURL)
print("Wrote \(outURL.path)")
SWIFT

EXTRA_INSET="${2:-4}"
swift "$SWIFT_HELPER" "$SRC_IMAGE" "$ASSETS_DIR/AppIcon.png" "$EXTRA_INSET"

# Lightweight copies for SwiftPM executable bundle & README
sips -z 512 512 "$ASSETS_DIR/AppIcon.png" --out "$APP_RES_DIR/AppIcon.png" >/dev/null
sips -z 256 256 "$ASSETS_DIR/AppIcon.png" --out "$DOCS_DIR/icon.png" >/dev/null

# Build macOS .iconset and compile AppIcon.icns
ICONSET_DIR="$TMP_DIR/AppIcon.iconset"
mkdir -p "$ICONSET_DIR"
sips -z 16 16     "$ASSETS_DIR/AppIcon.png" --out "$ICONSET_DIR/icon_16x16.png" >/dev/null
sips -z 32 32     "$ASSETS_DIR/AppIcon.png" --out "$ICONSET_DIR/icon_16x16@2x.png" >/dev/null
sips -z 32 32     "$ASSETS_DIR/AppIcon.png" --out "$ICONSET_DIR/icon_32x32.png" >/dev/null
sips -z 64 64     "$ASSETS_DIR/AppIcon.png" --out "$ICONSET_DIR/icon_32x32@2x.png" >/dev/null
sips -z 128 128   "$ASSETS_DIR/AppIcon.png" --out "$ICONSET_DIR/icon_128x128.png" >/dev/null
sips -z 256 256   "$ASSETS_DIR/AppIcon.png" --out "$ICONSET_DIR/icon_128x128@2x.png" >/dev/null
sips -z 256 256   "$ASSETS_DIR/AppIcon.png" --out "$ICONSET_DIR/icon_256x256.png" >/dev/null
sips -z 512 512   "$ASSETS_DIR/AppIcon.png" --out "$ICONSET_DIR/icon_256x256@2x.png" >/dev/null
sips -z 512 512   "$ASSETS_DIR/AppIcon.png" --out "$ICONSET_DIR/icon_512x512.png" >/dev/null
cp "$ASSETS_DIR/AppIcon.png" "$ICONSET_DIR/icon_512x512@2x.png"

iconutil -c icns "$ICONSET_DIR" -o "$ASSETS_DIR/AppIcon.icns"
echo "Created $ASSETS_DIR/AppIcon.icns"
