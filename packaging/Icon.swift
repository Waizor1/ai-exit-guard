import AppKit

// Render the Finder icon at each native size so small variants have crisp edges.
let folder = URL(fileURLWithPath:CommandLine.arguments[1])
for size in [16, 32, 128, 256, 512] {
    for scale in [1, 2] {
        let pixels = size * scale
        let bitmap = NSBitmapImageRep(bitmapDataPlanes:nil, pixelsWide:pixels, pixelsHigh:pixels,
            bitsPerSample:8, samplesPerPixel:4, hasAlpha:true, isPlanar:false, colorSpaceName:.deviceRGB,
            bytesPerRow:0, bitsPerPixel:0)!
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep:bitmap)
        let transform = NSAffineTransform()
        transform.scale(by:CGFloat(pixels)/128)
        transform.concat()
        let tile = NSBezierPath(roundedRect:NSRect(x:8,y:8,width:112,height:112), xRadius:24,yRadius:24)
        // Vectra Connect dark panel surface (#21262D -> #161B22 -> #0D1117)
        NSGradient(colorsAndLocations:
            (NSColor(srgbRed:33/255,green:38/255,blue:45/255,alpha:1), 0.0),
            (NSColor(srgbRed:22/255,green:27/255,blue:34/255,alpha:1), 0.45),
            (NSColor(srgbRed:13/255,green:17/255,blue:23/255,alpha:1), 1.0))!.draw(in:tile,angle:-45)

        // Subtle Vectra corner atmospheric glows (cyan top-left, violet top-right) clipped to tile
        NSGraphicsContext.saveGraphicsState()
        tile.addClip()
        if let cyanWash = NSGradient(colorsAndLocations:
            (NSColor(srgbRed:6/255,green:182/255,blue:212/255,alpha:0.24), 0.0),
            (NSColor(srgbRed:6/255,green:182/255,blue:212/255,alpha:0.0), 1.0)) {
            cyanWash.draw(fromCenter:NSPoint(x:22,y:112), radius:2, toCenter:NSPoint(x:22,y:112), radius:72, options:[])
        }
        if let violetWash = NSGradient(colorsAndLocations:
            (NSColor(srgbRed:121/255,green:80/255,blue:242/255,alpha:0.20), 0.0),
            (NSColor(srgbRed:121/255,green:80/255,blue:242/255,alpha:0.0), 1.0)) {
            violetWash.draw(fromCenter:NSPoint(x:112,y:106), radius:2, toCenter:NSPoint(x:112,y:106), radius:66, options:[])
        }
        NSGraphicsContext.restoreGraphicsState()

        // Crisp Vectra border (#484F58) with subtle cyan top rim
        NSColor(srgbRed:72/255,green:79/255,blue:88/255,alpha:1.0).setStroke()
        tile.lineWidth = 2.4
        tile.stroke()

        // Soft Vectra cyan ambient glow behind shield core (#3BC9DB)
        if let glow = NSGradient(colorsAndLocations:
            (NSColor(srgbRed:59/255,green:201/255,blue:219/255,alpha:0.30), 0.0),
            (NSColor(srgbRed:59/255,green:201/255,blue:219/255,alpha:0.0), 1.0)) {
            glow.draw(fromCenter:NSPoint(x:64,y:65), radius:2, toCenter:NSPoint(x:64,y:65), radius:36, options:[])
        }

        // Crisp luminous shield contour matching menu bar glyph
        let shield = NSBezierPath()
        shield.move(to:NSPoint(x:64,y:98))
        shield.line(to:NSPoint(x:93,y:87))
        shield.curve(to:NSPoint(x:95,y:83), controlPoint1:NSPoint(x:94.5,y:86.2), controlPoint2:NSPoint(x:95,y:84.8))
        shield.line(to:NSPoint(x:95,y:64))
        shield.curve(to:NSPoint(x:64,y:27), controlPoint1:NSPoint(x:95,y:46), controlPoint2:NSPoint(x:82,y:33))
        shield.curve(to:NSPoint(x:33,y:64), controlPoint1:NSPoint(x:46,y:33), controlPoint2:NSPoint(x:33,y:46))
        shield.line(to:NSPoint(x:33,y:83))
        shield.curve(to:NSPoint(x:35,y:87), controlPoint1:NSPoint(x:33,y:84.8), controlPoint2:NSPoint(x:33.5,y:86.2))
        shield.close()
        shield.lineWidth = 8.2
        shield.lineJoinStyle = .round
        shield.lineCapStyle = .round
        NSColor(srgbRed:1.0,green:1.0,blue:1.0,alpha:0.96).setStroke()
        shield.stroke()

        // Vectra cyan core dot (#3BC9DB)
        let core = NSBezierPath(ovalIn:NSRect(x:52.5,y:53.5,width:23,height:23))
        NSColor(srgbRed:59/255,green:201/255,blue:219/255,alpha:1).setFill()
        core.fill()
        NSGraphicsContext.restoreGraphicsState()
        let suffix = scale==2 ? "@2x" : ""
        let name = "icon_\(size)x\(size)\(suffix).png"
        try bitmap.representation(using:.png,properties:[:])!.write(to:folder.appendingPathComponent(name))
    }
}
