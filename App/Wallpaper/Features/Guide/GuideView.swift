import SwiftUI

struct GuideView: View {
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var settings: SettingsStore

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    HStack(spacing: 12) {
                        Image(systemName: "car.fill")
                            .font(.title3).foregroundStyle(.white)
                            .frame(width: 46, height: 46)
                            .background(Color.accentColor, in: RoundedRectangle(cornerRadius: 12))
                        Text(L("GUIDE_HEADER")).font(.headline)
                    }
                    .padding(.bottom, 2)

                    ForEach(steps) { step in
                        HStack(alignment: .top, spacing: 12) {
                            Image(systemName: step.icon)
                                .font(.body.weight(.semibold)).foregroundStyle(Color.accentColor)
                                .frame(width: 38, height: 38)
                                .background(Color.accentColor.opacity(0.12), in: Circle())
                            VStack(alignment: .leading, spacing: 3) {
                                Text(step.title).font(.subheadline.weight(.semibold))
                                Text(step.body).font(.footnote).foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(14)
                        .background(Color(uiColor: .secondarySystemGroupedBackground),
                                    in: RoundedRectangle(cornerRadius: 16, style: .continuous))
                    }

                    Image("CarPlayWallpaperPicker")
                        .resizable().scaledToFit()
                        .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
                        .overlay {
                            RoundedRectangle(cornerRadius: 16, style: .continuous)
                                .strokeBorder(Color.primary.opacity(0.08), lineWidth: 1)
                        }

                    Text(L("GUIDE_FOOTER"))
                        .font(.caption).foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .center)
                        .multilineTextAlignment(.center)
                        .padding(.top, 2)
                }
                .padding(20)
            }
            .background(Color(uiColor: .systemGroupedBackground))
            .navigationTitle(L("GUIDE_TITLE"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { Button(L("GUIDE_DONE")) { settings.hasSeenGuide = true; dismiss() } }
        }
    }

    private struct Step: Identifiable {
        let id: Int
        let icon: String
        let title: String
        let body: String
    }

    private var steps: [Step] {
        [Step(id: 0, icon: "car.fill", title: L("GUIDE_STEP1_TITLE"), body: L("GUIDE_STEP1_BODY")),
         Step(id: 1, icon: "arrow.clockwise", title: L("GUIDE_STEP2_TITLE"), body: L("GUIDE_STEP2_BODY")),
         Step(id: 2, icon: "photo.on.rectangle", title: L("GUIDE_STEP3_TITLE"), body: L("GUIDE_STEP3_BODY")),
         Step(id: 3, icon: "checkmark.circle.fill", title: L("GUIDE_STEP4_TITLE"), body: L("GUIDE_STEP4_BODY")),
         Step(id: 4, icon: "link", title: L("GUIDE_STEP5_TITLE"), body: L("GUIDE_STEP5_BODY"))]
    }
}
