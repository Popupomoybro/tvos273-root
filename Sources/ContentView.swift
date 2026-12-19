import SwiftUI

struct ContentView: View {
    let rows: [RowItem] = [
        RowItem(
            title: "V1. lockdownd TCP 62078",
            subtitle: "Сетевой сервис lockdownd, root, без sandbox-профиля. Порт 62078 на всех интерфейсах."
        ),
        RowItem(
            title: "V2. racoon IKE / IPsec",
            subtitle: "Демон racoon, парсер ASN.1 / DOI фазы 1/2. Root, без sandbox, через nehelper или MitM."
        ),
        RowItem(
            title: "V3. AirPlay / Remote Pairing",
            subtitle: "Локальная сеть → медиа-пайплайн AirPlay / remotepairingdeviced → sandbox escape."
        ),
        RowItem(
            title: "V4. MobileStorageMounter XPC",
            subtitle: "Unsandboxed root демон: amfi.can-load-trust-cache, pmap.load-trust-cache, diskimages.attach."
        ),
        RowItem(
            title: "V5. PineBoard UI",
            subtitle: "Системный UI tvOS, нет sandbox (no-sandbox), 179 entitlements, persona.create, TCC manager."
        ),
        RowItem(
            title: "V6. Kernel UAF: vnode link-lock",
            subtitle: "CVE-2026-132409. Фикс vnode_link_lock_suspended ABSENT в 24K5286g. Живой в этой сборке."
        ),
        RowItem(
            title: "V7. Kernel UAF: vmo snapshot",
            subtitle: "Отсутствует защита «Attempted fault beyond snapshotted file size». Живой vm_object UAF."
        ),
        RowItem(
            title: "V8. Kernel UAF: UPL retype",
            subtitle: "Отсутствует маркер vm_upl_sk_retype_back kalloc_type. Живой в kernel 27.3.0."
        ),
        RowItem(
            title: "V9. Kernel: phystokv_reason",
            subtitle: "Отсутствует символ phystokv_reason. Живой в kernel 27.3.0 T8110."
        ),
        RowItem(
            title: "V10. bin/ps setuid",
            subtitle: "Единственный setuid бинарник в ФС (uid 0, 4755). AMFI-блокируется, слабый вектор."
        ),
    ]

    var body: some View {
        NavigationStack {
            ScrollView {
                LazyVStack(spacing: 14) {
                    ForEach(rows) { row in
                        NavigationLink(destination: DetailView(row: row)) {
                            RowView(item: row)
                        }
                        .buttonStyle(.plain)
                        .focusable(true)
                        .focusEffect(true)
                    }
                }
                .padding(.horizontal, 40)
                .padding(.top, 80)
            }
            .navigationTitle("tvOS 27.3 Root Vectors")
            .navigationBarTitleDisplayMode(.large)
        }
    }
}

struct RowItem: Identifiable, Hashable {
    let id = UUID()
    let title: String
    let subtitle: String
}

struct RowView: View {
    let item: RowItem

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(item.title)
                .font(.headline)
                .foregroundColor(.primary)
                .lineLimit(1)
            Text(item.subtitle)
                .font(.subheadline)
                .foregroundColor(.secondary)
                .lineLimit(2)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.vertical, 12)
        .padding(.horizontal, 16)
        .background(
            RoundedRectangle(cornerRadius: 12)
                .fill(Color.black.opacity(0.15))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .stroke(Color.white.opacity(0.08), lineWidth: 1)
        )
    }
}

struct DetailView: View {
    let row: RowItem

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text(row.title)
                    .font(.largeTitle)
                    .fontWeight(.bold)
                Text(row.subtitle)
                    .font(.body)
                    .foregroundColor(.secondary)
                Divider()
                Text("Статус: проверено на прошивке tvOS 27.3 beta (24K5286g), Apple TV 4K 3gen (AppleTV14,1 / T8110).")
                    .font(.caption)
                    .foregroundColor(.secondary)
            }
            .padding(40)
        }
        .navigationTitle(row.title)
        .navigationBarTitleDisplayMode(.inline)
    }
}