import AppKit
import Foundation

// Generates a crisp multi-resolution macOS AppIcon.icns directly (no sips/iconutil required).
guard CommandLine.arguments.count >= 2 else {
    fputs("Usage: generate_icon.swift <output_icns_path>\n", stderr)
    exit(1)
}
let outPath = CommandLine.arguments[1]

func renderIconPNG(pixels: Int) -> Data? {
    guard let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: pixels,
        pixelsHigh: pixels,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: 0,
        bitsPerPixel: 0
    ), let ctx = NSGraphicsContext(bitmapImageRep: rep) else {
        return nil
    }

    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = ctx
    let cg = ctx.cgContext
    let scale = CGFloat(pixels) / 1024.0
    cg.scaleBy(x: scale, y: scale)

    // Rounded macOS squircle background
    let rect = CGRect(x: 64, y: 64, width: 896, height: 896)
    let bgPath = CGPath(roundedRect: rect, cornerWidth: 200, cornerHeight: 200, transform: nil)
    cg.saveGState()
    cg.addPath(bgPath)
    cg.clip()

    let colors = [
        NSColor(calibratedRed: 0.08, green: 0.16, blue: 0.34, alpha: 1.0).cgColor,
        NSColor(calibratedRed: 0.05, green: 0.42, blue: 0.56, alpha: 1.0).cgColor
    ] as CFArray
    let space = CGColorSpaceCreateDeviceRGB()
    if let gradient = CGGradient(colorsSpace: space, colors: colors, locations: [0.0, 1.0]) {
        cg.drawLinearGradient(
            gradient,
            start: CGPoint(x: 512, y: 960),
            end: CGPoint(x: 512, y: 64),
            options: []
        )
    }
    cg.restoreGState()

    // Subtle inner highlight border
    cg.addPath(bgPath)
    cg.setStrokeColor(NSColor.white.withAlphaComponent(0.22).cgColor)
    cg.setLineWidth(12)
    cg.strokePath()

    // Shield silhouette
    let shield = CGMutablePath()
    shield.move(to: CGPoint(x: 512, y: 808))
    shield.addLine(to: CGPoint(x: 742, y: 718))
    shield.addCurve(
        to: CGPoint(x: 512, y: 218),
        control1: CGPoint(x: 742, y: 460),
        control2: CGPoint(x: 635, y: 295)
    )
    shield.addCurve(
        to: CGPoint(x: 282, y: 718),
        control1: CGPoint(x: 389, y: 295),
        control2: CGPoint(x: 282, y: 460)
    )
    shield.closeSubpath()

    cg.addPath(shield)
    cg.setFillColor(NSColor.white.withAlphaComponent(0.96).cgColor)
    cg.fillPath()

    // Checkmark inside shield
    let check = CGMutablePath()
    check.move(to: CGPoint(x: 404, y: 520))
    check.addLine(to: CGPoint(x: 486, y: 432))
    check.addLine(to: CGPoint(x: 636, y: 616))

    cg.addPath(check)
    cg.setStrokeColor(NSColor(calibratedRed: 0.06, green: 0.48, blue: 0.44, alpha: 1.0).cgColor)
    cg.setLineWidth(58)
    cg.setLineCap(.round)
    cg.setLineJoin(.round)
    cg.strokePath()

    NSGraphicsContext.restoreGraphicsState()
    return rep.representation(using: .png, properties: [:])
}

func bigEndianUInt32(_ value: UInt32) -> Data {
    var be = value.bigEndian
    return Data(bytes: &be, count: 4)
}

// Standard PNG-backed Apple ICNS chunk types
let specs: [(fourCC: String, pixels: Int)] = [
    ("icp4", 16),
    ("icp5", 32),
    ("ic11", 32),
    ("icp6", 64),
    ("ic12", 64),
    ("ic07", 128),
    ("ic13", 256),
    ("ic08", 256),
    ("ic14", 512),
    ("ic09", 512),
    ("ic10", 1024)
]

var body = Data()
for spec in specs {
    guard let png = renderIconPNG(pixels: spec.pixels) else {
        fputs("Failed to render \(spec.pixels)px PNG\n", stderr)
        exit(1)
    }
    body.append(spec.fourCC.data(using: .ascii)!)
    body.append(bigEndianUInt32(UInt32(8 + png.count)))
    body.append(png)
}

var icns = Data()
icns.append("icns".data(using: .ascii)!)
icns.append(bigEndianUInt32(UInt32(8 + body.count)))
icns.append(body)

try icns.write(to: URL(fileURLWithPath: outPath))
print("Generated multi-resolution AppIcon.icns (\(icns.count) bytes) at \(outPath)")
