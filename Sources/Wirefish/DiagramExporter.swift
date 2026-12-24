import AppKit
import CoreGraphics
import Foundation
import SwiftUI
import UniformTypeIdentifiers
import WirefishCore

@MainActor
enum DiagramExporter {
    static func renderPNGData(
        document: DiagramDocument,
        theme: DiagramExportTheme,
        scale: CGFloat = 2.0
    ) -> Data? {
        let size = DiagramCanvasView.computeSize(for: document)
        let view = DiagramCanvasView(document: document, theme: theme)
            .frame(width: size.width, height: size.height)
        let renderer = ImageRenderer(content: view)
        renderer.scale = scale
        guard let cgImage = renderer.cgImage else { return nil }
        let rep = NSBitmapImageRep(cgImage: cgImage)
        return rep.representation(using: .png, properties: [:])
    }

    static func renderPDFData(
        document: DiagramDocument,
        theme: DiagramExportTheme
    ) -> Data? {
        let size = DiagramCanvasView.computeSize(for: document)
        let view = DiagramCanvasView(document: document, theme: theme)
            .frame(width: size.width, height: size.height)
        let renderer = ImageRenderer(content: view)
        let pdfData = NSMutableData()

        renderer.render { renderSize, renderInContext in
            var mediaBox = CGRect(origin: .zero, size: renderSize)
            guard let consumer = CGDataConsumer(data: pdfData as CFMutableData),
                  let context = CGContext(consumer: consumer, mediaBox: &mediaBox, nil) else {
                return
            }
            context.beginPDFPage(nil)
            renderInContext(context)
            context.endPDFPage()
            context.closePDF()
        }

        return pdfData.length > 0 ? (pdfData as Data) : nil
    }

    static func presentSavePNG(document: DiagramDocument, theme: DiagramExportTheme) -> String? {
        let panel = NSSavePanel()
        panel.title = "Export Activity Diagram as PNG"
        panel.nameFieldStringValue = "\(sanitizedBaseName(for: document)).png"
        panel.allowedContentTypes = [.png]

        guard panel.runModal() == .OK, let url = panel.url else { return nil }
        guard let data = renderPNGData(document: document, theme: theme) else {
            return "Could not render PNG image."
        }
        do {
            try data.write(to: url, options: .atomic)
            return "Saved \(url.lastPathComponent)"
        } catch {
            return "Failed to save PNG: \(error.localizedDescription)"
        }
    }

    static func presentSavePDF(document: DiagramDocument, theme: DiagramExportTheme) -> String? {
        let panel = NSSavePanel()
        panel.title = "Export Activity Diagram as PDF"
        panel.nameFieldStringValue = "\(sanitizedBaseName(for: document)).pdf"
        panel.allowedContentTypes = [.pdf]

        guard panel.runModal() == .OK, let url = panel.url else { return nil }
        guard let data = renderPDFData(document: document, theme: theme) else {
            return "Could not render vector PDF."
        }
        do {
            try data.write(to: url, options: .atomic)
            return "Saved \(url.lastPathComponent)"
        } catch {
            return "Failed to save PDF: \(error.localizedDescription)"
        }
    }

    static func presentSaveMermaid(document: DiagramDocument, asMarkdown: Bool = false) -> String? {
        let panel = NSSavePanel()
        panel.title = asMarkdown ? "Export Mermaid Markdown Block" : "Export Mermaid Diagram"
        let ext = asMarkdown ? "md" : "mmd"
        panel.nameFieldStringValue = "\(sanitizedBaseName(for: document)).\(ext)"
        if let type = UTType(filenameExtension: ext) {
            panel.allowedContentTypes = [type, .plainText]
        } else {
            panel.allowedContentTypes = [.plainText]
        }

        guard panel.runModal() == .OK, let url = panel.url else { return nil }
        let content = asMarkdown
            ? MermaidDiagramRenderer.renderMarkdownBlock(document)
            : MermaidDiagramRenderer.render(document)
        do {
            try Data(content.utf8).write(to: url, options: .atomic)
            return "Saved \(url.lastPathComponent)"
        } catch {
            return "Failed to save Mermaid file: \(error.localizedDescription)"
        }
    }

    static func copyImage(document: DiagramDocument, theme: DiagramExportTheme) -> String {
        guard let data = renderPNGData(document: document, theme: theme),
              let image = NSImage(data: data) else {
            return "Could not render diagram image."
        }
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setData(data, forType: .png)
        pb.writeObjects([image])
        return "Copied PNG image to clipboard"
    }

    static func copyMermaid(document: DiagramDocument, asMarkdownBlock: Bool) -> String {
        let text = asMarkdownBlock
            ? MermaidDiagramRenderer.renderMarkdownBlock(document)
            : MermaidDiagramRenderer.render(document)
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(text, forType: .string)
        return asMarkdownBlock ? "Copied Markdown Mermaid block" : "Copied Mermaid code"
    }

    private static func sanitizedBaseName(for document: DiagramDocument) -> String {
        let raw = "wirefish-\(document.kind.rawValue)-\(document.title)".lowercased()
        let allowed = raw.map { ch -> Character in
            ch.isLetter || ch.isNumber ? ch : "-"
        }
        let collapsed = String(allowed)
            .split(separator: "-", omittingEmptySubsequences: true)
            .prefix(6)
            .joined(separator: "-")
        return collapsed.isEmpty ? "wirefish-diagram" : collapsed
    }
}
