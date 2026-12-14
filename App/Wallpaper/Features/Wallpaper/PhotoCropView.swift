import SwiftUI
import CoreGraphics

struct PhotoCropRequest: Identifiable {
    let id = UUID()
    let target: WallpaperTarget
    let data: Data
    let preview: CGImage
    let pixelSize: CGSize
    let channelOrder: CPBitmapTemplate.ChannelOrder
}

@MainActor
struct PhotoCropView: View {
    let image: CGImage
    let targetPixelSize: CGSize
    let onSaveCropSize: (SettingsStore.CropSize?) -> Void
    let onConfirm: (CGPoint, CGSize) async throws -> Void
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    @State private var center = CGPoint(x: 0.5, y: 0.5)
    @State private var zoom: CGFloat = 1
    @State private var isSaving = false
    @State private var errorMessage: String?
    @State private var widthInput: String
    @State private var heightInput: String
    @State private var usesCustomSize: Bool
    @State private var referenceEdge: Int
    @FocusState private var focusedDimension: Dimension?

    private enum Dimension: Hashable { case width, height }
    private static let ratios = [("16:9", 16, 9), ("9:16", 9, 16), ("4:3", 4, 3),
                                 ("3:4", 3, 4), ("1:1", 1, 1), ("21:9", 21, 9), ("8:3", 8, 3)]

    init(image: CGImage, targetPixelSize: CGSize,
         customCropSize: SettingsStore.CropSize? = SettingsStore.shared.customCropSize,
         onSaveCropSize: @escaping (SettingsStore.CropSize?) -> Void = { SettingsStore.shared.customCropSize = $0 },
         onConfirm: @escaping (CGPoint, CGSize) async throws -> Void) {
        self.image = image
        self.targetPixelSize = targetPixelSize
        self.onSaveCropSize = onSaveCropSize
        self.onConfirm = onConfirm
        let initialWidth = customCropSize?.width ?? Int(targetPixelSize.width)
        let initialHeight = customCropSize?.height ?? Int(targetPixelSize.height)
        _widthInput = State(initialValue: String(initialWidth))
        _heightInput = State(initialValue: String(initialHeight))
        _usesCustomSize = State(initialValue: customCropSize != nil)
        _referenceEdge = State(initialValue: max(1, max(initialWidth, initialHeight)))
    }

    private static func parseDimension(_ text: String) -> Int? {
        let normalized = String(text.trimmingCharacters(in: .whitespacesAndNewlines).map { char -> Character in
            guard let scalar = char.unicodeScalars.first, char.unicodeScalars.count == 1,
                  (0xFF10...0xFF19).contains(scalar.value),
                  let ascii = UnicodeScalar(scalar.value - 0xFF10 + 0x30) else { return char }
            return Character(ascii)
        })
        return Int(normalized)
    }

    private var parsedCropSize: SettingsStore.CropSize? {
        guard let width = Self.parseDimension(widthInput),
              let height = Self.parseDimension(heightInput) else { return nil }
        return SettingsStore.CropSize(width: width, height: height)
    }

    private var outputPixelSize: CGSize? { parsedCropSize?.cgSize }

    private var widthBinding: Binding<String> {
        Binding(
            get: { widthInput },
            set: { newValue in
                guard widthInput != newValue else { return }
                widthInput = newValue
                usesCustomSize = true
                if let size = parsedCropSize { referenceEdge = max(size.width, size.height) }
            }
        )
    }

    private var heightBinding: Binding<String> {
        Binding(
            get: { heightInput },
            set: { newValue in
                guard heightInput != newValue else { return }
                heightInput = newValue
                usesCustomSize = true
                if let size = parsedCropSize { referenceEdge = max(size.width, size.height) }
            }
        )
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 12) {
                VStack(spacing: 8) {
                    HStack(spacing: 10) {
                        TextField(L("CROP_WIDTH"), text: widthBinding)
                            .focused($focusedDimension, equals: .width)
                            .accessibilityLabel(L("CROP_WIDTH"))
                        Text("×").foregroundStyle(.secondary)
                        TextField(L("CROP_HEIGHT"), text: heightBinding)
                            .focused($focusedDimension, equals: .height)
                            .accessibilityLabel(L("CROP_HEIGHT"))
                    }
                    .keyboardType(.numberPad)
                    .multilineTextAlignment(.center)
                    .textFieldStyle(.roundedBorder)
                    .disabled(isSaving)
                    .padding(12)
                    .background(Color(uiColor: .secondarySystemGroupedBackground),
                                in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                    if outputPixelSize == nil {
                        Text(L("CROP_SIZE_INVALID")).font(.caption).foregroundStyle(.red)
                            .fixedSize(horizontal: false, vertical: true)
                    } else {
                        Text(L("CROP_SIZE_HINT")).font(.caption2).foregroundStyle(.secondary)
                            .lineLimit(1).minimumScaleFactor(0.8)
                    }
                }
                CropCanvasView(image: image, size: outputPixelSize ?? targetPixelSize,
                               isSaving: isSaving, center: $center, zoom: $zoom)
                VStack(alignment: .leading, spacing: 8) {
                    Text(L("CROP_RATIOS")).font(.caption).foregroundStyle(.secondary)
                    HStack(spacing: 8) {
                        ratioChip(L("CROP_SYSTEM_SIZE"), selected: !usesCustomSize) {
                            focusedDimension = nil
                            let systemWidth = Int(targetPixelSize.width)
                            let systemHeight = Int(targetPixelSize.height)
                            widthInput = String(systemWidth)
                            heightInput = String(systemHeight)
                            usesCustomSize = false
                            referenceEdge = max(1, max(systemWidth, systemHeight))
                        }
                        ForEach(0..<3, id: \.self) { index in
                            ratioChip(Self.ratios[index].0, selected: isMatchingRatio(index)) {
                                selectRatio(index)
                            }
                        }
                    }
                    HStack(spacing: 8) {
                        ForEach(3..<Self.ratios.count, id: \.self) { index in
                            ratioChip(Self.ratios[index].0, selected: isMatchingRatio(index)) {
                                selectRatio(index)
                            }
                        }
                    }
                }.disabled(isSaving)
            }
            .padding(16)
            .background(Color(uiColor: .systemGroupedBackground))
            .navigationTitle(L("CROP_TITLE"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L("COMMON_CANCEL")) { dismiss() }.disabled(isSaving)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(L("CROP_USE_PHOTO")) { confirm() }.disabled(isSaving || outputPixelSize == nil)
                }
                ToolbarItemGroup(placement: .keyboard) {
                    Spacer()
                    Button(L("COMMON_OK")) { focusedDimension = nil }
                }
            }
            .interactiveDismissDisabled(true) // pan-down on the photo must not pull the sheet
            .alert(L("COMMON_ERROR"), isPresented: Binding(get: { errorMessage != nil }, set: {
                if !$0 { errorMessage = nil }
            })) {
                Button(L("COMMON_OK")) { errorMessage = nil }
            } message: { Text(errorMessage ?? "") }
        }
    }

    private func ratioChip(_ title: String, selected: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.footnote.weight(selected ? .semibold : .regular))
                .foregroundStyle(selected ? Color.white : Color.primary)
                .padding(.horizontal, 6).padding(.vertical, 8)
                .frame(maxWidth: .infinity)
                .lineLimit(1).minimumScaleFactor(0.8)
                .background(selected ? Color.accentColor : Color(uiColor: .tertiarySystemFill),
                            in: Capsule())
        }.buttonStyle(.plain)
    }

    fileprivate static func clampedOffset(center: CGPoint, scaled: CGSize, frame: CGSize,
                                          translation: CGSize) -> CGSize {
        let limitX = max(0, (scaled.width - frame.width) / 2)
        let limitY = max(0, (scaled.height - frame.height) / 2)
        return CGSize(width: min(limitX, max(-limitX, (0.5 - center.x) * scaled.width + translation.width)),
                      height: min(limitY, max(-limitY, (0.5 - center.y) * scaled.height + translation.height)))
    }

    private func isMatchingRatio(_ index: Int) -> Bool {
        guard usesCustomSize, let size = parsedCropSize else { return false }
        let ratio = Self.ratios[index]
        return size.width * ratio.2 == size.height * ratio.1
    }

    private func selectRatio(_ index: Int) {
        let ratio = Self.ratios[index]
        let edge = max(1, referenceEdge)
        let maxRatioSide = max(ratio.1, ratio.2)
        let pixelLimit = Int(sqrt(Double(SettingsStore.CropSize.maxPixels) / Double(ratio.1 * ratio.2)))
        let sideLimit = SettingsStore.CropSize.maxDimension / maxRatioSide
        let idealFactor = Int((Double(edge) / Double(maxRatioSide)).rounded())
        let factor = max(1, min(idealFactor, min(pixelLimit, sideLimit)))
        focusedDimension = nil
        widthInput = String(ratio.1 * factor)
        heightInput = String(ratio.2 * factor)
        usesCustomSize = true
    }

    private func confirm() {
        guard !isSaving, let cropSize = parsedCropSize else { return }
        let size = cropSize.cgSize
        let scale = max(size.width / CGFloat(image.width), size.height / CGFloat(image.height)) * zoom
        let scaled = CGSize(width: CGFloat(image.width) * scale, height: CGFloat(image.height) * scale)
        let offset = Self.clampedOffset(center: center, scaled: scaled, frame: size, translation: .zero)
        let cropCenter = CGPoint(x: 0.5 - offset.width / scaled.width,
                                 y: 0.5 - offset.height / scaled.height)
        let savedSize = usesCustomSize ? cropSize : nil
        focusedDimension = nil
        isSaving = true
        Task {
            do {
                try await onConfirm(cropCenter, size)
                onSaveCropSize(savedSize)
                dismiss()
            } catch { errorMessage = error.localizedDescription }
            isSaving = false
        }
    }
}

/// Isolated so drag/pinch gesture state only re-renders the canvas, not the
/// whole crop page; the photo moves by layer transform, never by relayout.
private struct CropCanvasView: View {
    let image: CGImage
    let size: CGSize
    let isSaving: Bool
    @Binding var center: CGPoint
    @Binding var zoom: CGFloat
    @Environment(\.colorScheme) private var colorScheme
    @State private var dragOffset = CGSize.zero
    @State private var pinchScale: CGFloat = 1

    var body: some View {
        GeometryReader { proxy in
            let maxW = max(1, proxy.size.width * 0.86)
            let maxH = max(1, proxy.size.height * 0.86)
            let fitScale = min(maxW / max(1, size.width), maxH / max(1, size.height))
            let frame = CGSize(width: max(1, size.width * fitScale), height: max(1, size.height * fitScale))
            let liveZoom = min(5, max(1, zoom * pinchScale))
            let baseScale = max(frame.width / CGFloat(image.width), frame.height / CGFloat(image.height))
            let baseScaled = CGSize(width: CGFloat(image.width) * baseScale,
                                    height: CGFloat(image.height) * baseScale)
            let scaled = CGSize(width: baseScaled.width * liveZoom, height: baseScaled.height * liveZoom)
            let offset = PhotoCropView.clampedOffset(center: center, scaled: scaled, frame: frame,
                                                     translation: dragOffset)
            Color(uiColor: .secondarySystemBackground)
                .overlay {
                    Image(decorative: image, scale: 1)
                        .resizable()
                        .frame(width: baseScaled.width, height: baseScaled.height)
                        .drawingGroup()
                        .scaleEffect(liveZoom)
                        .offset(x: offset.width, y: offset.height)
                }
                .overlay {
                    CropFrameOverlay(frameSize: frame, colorScheme: colorScheme)
                        .equatable()
                        .allowsHitTesting(false)
                }
                .frame(width: proxy.size.width, height: proxy.size.height)
                .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                .overlay {
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .strokeBorder(Color.primary.opacity(0.08), lineWidth: 1)
                        .allowsHitTesting(false)
                }
                .overlay {
                    CropGestureCapture(
                        isEnabled: !isSaving,
                        onPanChanged: { dragOffset = $0 },
                        onPanEnded: { translation in
                            let offset = PhotoCropView.clampedOffset(center: center, scaled: scaled,
                                                                     frame: frame, translation: translation)
                            center = CGPoint(x: 0.5 - offset.width / scaled.width,
                                             y: 0.5 - offset.height / scaled.height)
                            dragOffset = .zero
                        },
                        onPinchChanged: { pinchScale = $0 },
                        onPinchEnded: { magnification in
                            zoom = min(5, max(1, zoom * magnification))
                            let newScaled = CGSize(width: baseScaled.width * zoom,
                                                   height: baseScaled.height * zoom)
                            let offset = PhotoCropView.clampedOffset(center: center, scaled: newScaled,
                                                                     frame: frame, translation: .zero)
                            center = CGPoint(x: 0.5 - offset.width / newScaled.width,
                                             y: 0.5 - offset.height / newScaled.height)
                            pinchScale = 1
                        },
                        onDoubleTap: {
                            zoom = 1; center = CGPoint(x: 0.5, y: 0.5)
                        })
                }
        }
    }
}

/// UIKit pan/pinch recognizers: SwiftUI's DragGesture combined with a
/// simultaneous MagnifyGesture defers live updates until touch-up, so the
/// photo only moved on release. UIKit recognizers track the finger live.
private struct CropGestureCapture: UIViewRepresentable {
    var isEnabled: Bool
    var onPanChanged: (CGSize) -> Void
    var onPanEnded: (CGSize) -> Void
    var onPinchChanged: (CGFloat) -> Void
    var onPinchEnded: (CGFloat) -> Void
    var onDoubleTap: () -> Void

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeUIView(context: Context) -> UIView {
        let view = UIView()
        view.backgroundColor = .clear
        let coordinator = context.coordinator
        let pan = UIPanGestureRecognizer(target: coordinator, action: #selector(Coordinator.handlePan(_:)))
        let pinch = UIPinchGestureRecognizer(target: coordinator, action: #selector(Coordinator.handlePinch(_:)))
        let tap = UITapGestureRecognizer(target: coordinator, action: #selector(Coordinator.handleTap(_:)))
        tap.numberOfTapsRequired = 2
        pan.delegate = coordinator
        pinch.delegate = coordinator
        view.addGestureRecognizer(pan)
        view.addGestureRecognizer(pinch)
        view.addGestureRecognizer(tap)
        coordinator.recognizers = [pan, pinch, tap]
        return view
    }

    func updateUIView(_ view: UIView, context: Context) {
        let coordinator = context.coordinator
        coordinator.onPanChanged = onPanChanged
        coordinator.onPanEnded = onPanEnded
        coordinator.onPinchChanged = onPinchChanged
        coordinator.onPinchEnded = onPinchEnded
        coordinator.onDoubleTap = onDoubleTap
        coordinator.recognizers.forEach { $0.isEnabled = isEnabled }
    }

    final class Coordinator: NSObject, UIGestureRecognizerDelegate {
        var recognizers: [UIGestureRecognizer] = []
        var onPanChanged: ((CGSize) -> Void)?
        var onPanEnded: ((CGSize) -> Void)?
        var onPinchChanged: ((CGFloat) -> Void)?
        var onPinchEnded: ((CGFloat) -> Void)?
        var onDoubleTap: (() -> Void)?

        func gestureRecognizer(_ gestureRecognizer: UIGestureRecognizer,
                               shouldRecognizeSimultaneouslyWith other: UIGestureRecognizer) -> Bool { true }

        @objc func handlePan(_ recognizer: UIPanGestureRecognizer) {
            let translation = recognizer.translation(in: recognizer.view)
            let size = CGSize(width: translation.x, height: translation.y)
            switch recognizer.state {
            case .changed: onPanChanged?(size)
            case .ended, .cancelled, .failed: onPanEnded?(size)
            default: break
            }
        }

        @objc func handlePinch(_ recognizer: UIPinchGestureRecognizer) {
            switch recognizer.state {
            case .changed: onPinchChanged?(recognizer.scale)
            case .ended, .cancelled, .failed: onPinchEnded?(recognizer.scale)
            default: break
            }
        }

        @objc func handleTap(_ recognizer: UITapGestureRecognizer) {
            if recognizer.state == .ended { onDoubleTap?() }
        }
    }
}

/// High-contrast crop overlay locked to the viewport's own coordinate space so
/// oversized scaled photos never shift the cutout, with dual dark/light strokes
/// that stay legible on pure white, pure black and colorful wallpapers alike.
private struct CropFrameOverlay: View, Equatable {
    let frameSize: CGSize
    let colorScheme: ColorScheme

    var body: some View {
        Canvas { context, canvasSize in
            let cropRect = CGRect(x: (canvasSize.width - frameSize.width) / 2,
                                  y: (canvasSize.height - frameSize.height) / 2,
                                  width: frameSize.width,
                                  height: frameSize.height)

            var scrim = Path()
            scrim.addRect(CGRect(origin: .zero, size: canvasSize))
            scrim.addRect(cropRect)
            context.fill(scrim,
                         with: .color(Color(uiColor: .secondarySystemBackground).opacity(0.50)),
                         style: FillStyle(eoFill: true))

            if cropRect.width >= 30, cropRect.height >= 30 {
                var grid = Path()
                for step in 1...2 {
                    let x = cropRect.minX + cropRect.width * CGFloat(step) / 3
                    grid.move(to: CGPoint(x: x, y: cropRect.minY))
                    grid.addLine(to: CGPoint(x: x, y: cropRect.maxY))
                    let y = cropRect.minY + cropRect.height * CGFloat(step) / 3
                    grid.move(to: CGPoint(x: cropRect.minX, y: y))
                    grid.addLine(to: CGPoint(x: cropRect.maxX, y: y))
                }
                context.stroke(grid, with: .color(.black.opacity(0.30)), lineWidth: 1.5)
                context.stroke(grid, with: .color(.white.opacity(0.55)), lineWidth: 0.75)
            }

            let outerBorder = Path(cropRect.insetBy(dx: -0.75, dy: -0.75))
            let innerBorder = Path(cropRect)
            context.stroke(outerBorder, with: .color(.black.opacity(0.75)), lineWidth: 1.5)
            context.stroke(innerBorder, with: .color(.white), lineWidth: 1.5)

            let minSide = min(cropRect.width, cropRect.height)
            if minSide >= 16 {
                let arm = min(20, max(7, minSide * 0.25))
                let r = cropRect.insetBy(dx: -0.5, dy: -0.5)
                var corners = Path()
                corners.move(to: CGPoint(x: r.minX, y: r.minY + arm))
                corners.addLine(to: CGPoint(x: r.minX, y: r.minY))
                corners.addLine(to: CGPoint(x: r.minX + arm, y: r.minY))

                corners.move(to: CGPoint(x: r.maxX - arm, y: r.minY))
                corners.addLine(to: CGPoint(x: r.maxX, y: r.minY))
                corners.addLine(to: CGPoint(x: r.maxX, y: r.minY + arm))

                corners.move(to: CGPoint(x: r.minX, y: r.maxY - arm))
                corners.addLine(to: CGPoint(x: r.minX, y: r.maxY))
                corners.addLine(to: CGPoint(x: r.minX + arm, y: r.maxY))

                corners.move(to: CGPoint(x: r.maxX - arm, y: r.maxY))
                corners.addLine(to: CGPoint(x: r.maxX, y: r.maxY))
                corners.addLine(to: CGPoint(x: r.maxX, y: r.maxY - arm))

                context.stroke(corners, with: .color(.black.opacity(0.65)),
                               style: StrokeStyle(lineWidth: 5, lineCap: .square, lineJoin: .miter))
                context.stroke(corners, with: .color(.white),
                               style: StrokeStyle(lineWidth: 3, lineCap: .square, lineJoin: .miter))
            }
        }
    }
}
