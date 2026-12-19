import UIKit

private weak var g_appDelegate: AppDelegate?

@_cdecl("tvos_log_shim")
public func tvos_log_shim(_ line: UnsafePointer<CChar>?) {
    guard let line = line else { return }
    let text = String(cString: line)
    DispatchQueue.main.async {
        g_appDelegate?.log(text)
    }
}

@main
class AppDelegate: UIResponder, UIApplicationDelegate {

    var window: UIWindow?
    let textView = UITextView()
    let queue = DispatchQueue(label: "tvos.run")

    // stage indicators
    let stageVnode = UIView()
    let stageVmo   = UIView()
    let stageKrw   = UIView()
    let stageRoot  = UIView()
    let stageNet   = UIView()

    func colorForLine(_ s: String) -> UIColor {
        let low = s.lowercased()
        if low.contains("[!]") || low.contains("[-]") || low.contains("error") || low.contains("failed") || low.contains("panic") {
            return UIColor(red: 1.0, green: 0.4, blue: 0.4, alpha: 1.0)   // red
        }
        if low.contains("[+]") || low.contains("ok") || low.contains("uid=0") || low.contains("root achieved") {
            return UIColor(red: 0.4, green: 1.0, blue: 0.4, alpha: 1.0)   // bright green
        }
        if low.contains("[krw]") { return UIColor(red: 0.8, green: 0.4, blue: 1.0, alpha: 1.0) } // purple
        if low.contains("[vmo]") { return UIColor(red: 1.0, green: 0.8, blue: 0.2, alpha: 1.0) } // yellow
        if low.contains("[vnode]") { return UIColor(red: 0.2, green: 1.0, blue: 0.4, alpha: 1.0) } // green
        if low.contains("[net]") { return UIColor(red: 0.2, green: 0.8, blue: 1.0, alpha: 1.0) } // cyan
        if low.contains("[dev]") { return UIColor(red: 0.6, green: 0.6, blue: 1.0, alpha: 1.0) } // light blue
        if low.contains("[*]") { return UIColor.white }
        return UIColor(red: 0.2, green: 0.8, blue: 0.3, alpha: 1.0) // default green
    }

    func log(_ s: String) {
        DispatchQueue.main.async {
            let attr = NSMutableAttributedString(string: s + "\n",
                attributes: [.foregroundColor: self.colorForLine(s),
                             .font: UIFont.monospacedSystemFont(ofSize: 11, weight: .regular)])
            let existing = self.textView.attributedText.mutableCopy() as! NSMutableAttributedString
            existing.append(attr)
            self.textView.attributedText = existing
            let ns = existing.string as NSString
            self.textView.scrollRangeToVisible(NSRange(location: ns.length, length: 0))
        }
    }

    func setStage(_ view: UIView, active: Bool) {
        view.layer.borderWidth = active ? 2.0 : 0.5
        view.layer.borderColor = active ? UIColor.white.cgColor : UIColor.gray.cgColor
        view.alpha = active ? 1.0 : 0.35
    }

    func application(_ application: UIApplication,
                     didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {

        window = UIWindow(frame: UIScreen.main.bounds)
        let vc = UIViewController()
        vc.view.backgroundColor = .black

        // gradient background
        let gradient = CAGradientLayer()
        gradient.frame = vc.view.bounds
        gradient.colors = [
            UIColor(red: 0.05, green: 0.05, blue: 0.10, alpha: 1.0).cgColor,
            UIColor.black.cgColor,
            UIColor(red: 0.05, green: 0.05, blue: 0.10, alpha: 1.0).cgColor
        ]
        gradient.startPoint = CGPoint(x: 0.0, y: 0.0)
        gradient.endPoint = CGPoint(x: 1.0, y: 1.0)
        vc.view.layer.insertSublayer(gradient, at: 0)

        // title
        let title = UILabel()
        title.text = "appleTvRoot  —  tvOS 27.3 beta 24K5286g"
        title.font = UIFont.monospacedSystemFont(ofSize: 17, weight: .bold)
        title.textColor = UIColor(red: 0.2, green: 1.0, blue: 0.4, alpha: 1.0)
        title.textAlignment = .center
        title.translatesAutoresizingMaskIntoConstraints = false
        vc.view.addSubview(title)

        // text view
        textView.backgroundColor = UIColor(red: 0.0, green: 0.0, blue: 0.0, alpha: 0.55)
        textView.layer.cornerRadius = 12
        textView.layer.borderWidth = 1.0
        textView.layer.borderColor = UIColor(red: 0.2, green: 0.8, blue: 0.4, alpha: 0.6).cgColor
        textView.textContainerInset = UIEdgeInsets(top: 14, left: 14, bottom: 14, right: 14)
        textView.isSelectable = false
        textView.font = UIFont.monospacedSystemFont(ofSize: 11, weight: .regular)
        textView.translatesAutoresizingMaskIntoConstraints = false
        vc.view.addSubview(textView)

        // status line
        let status = UILabel()
        status.text = "Press Play on remote to stop"
        status.font = UIFont.monospacedSystemFont(ofSize: 11, weight: .medium)
        status.textColor = UIColor(red: 0.6, green: 0.6, blue: 0.6, alpha: 1.0)
        status.textAlignment = .center
        status.translatesAutoresizingMaskIntoConstraints = false
        vc.view.addSubview(status)

        // stage indicators row
        let row = UIStackView()
        row.axis = .horizontal
        row.distribution = .fillEqually
        row.spacing = 16
        row.translatesAutoresizingMaskIntoConstraints = false
        vc.view.addSubview(row)

        let stages: [(UIView, String)] = [
            (stageVnode, "VNODE"),
            (stageVmo,   "VMO"),
            (stageKrw,   "KRW"),
            (stageRoot,  "ROOT"),
            (stageNet,   "NET")
        ]
        for (v, label) in stages {
            v.layer.cornerRadius = 6
            v.backgroundColor = UIColor(red: 0.1, green: 0.1, blue: 0.15, alpha: 1.0)
            v.layer.borderWidth = 0.5
            v.layer.borderColor = UIColor.gray.cgColor
            v.heightAnchor.constraint(equalToConstant: 34).isActive = true
            let lbl = UILabel()
            lbl.text = label
            lbl.font = UIFont.monospacedSystemFont(ofSize: 10, weight: .bold)
            lbl.textColor = UIColor.white.withAlphaComponent(0.7)
            lbl.textAlignment = .center
            lbl.translatesAutoresizingMaskIntoConstraints = false
            v.addSubview(lbl)
            lbl.centerXAnchor.constraint(equalTo: v.centerXAnchor).isActive = true
            lbl.centerYAnchor.constraint(equalTo: v.centerYAnchor).isActive = true
            row.addArrangedSubview(v)
        }

        NSLayoutConstraint.activate([
            title.topAnchor.constraint(equalTo: vc.view.safeAreaLayoutGuide.topAnchor, constant: 30),
            title.leadingAnchor.constraint(equalTo: vc.view.leadingAnchor, constant: 30),
            title.trailingAnchor.constraint(equalTo: vc.view.trailingAnchor, constant: -30),

            textView.topAnchor.constraint(equalTo: title.bottomAnchor, constant: 24),
            textView.leadingAnchor.constraint(equalTo: vc.view.leadingAnchor, constant: 30),
            textView.trailingAnchor.constraint(equalTo: vc.view.trailingAnchor, constant: -30),
            textView.bottomAnchor.constraint(equalTo: row.topAnchor, constant: -24),

            status.topAnchor.constraint(equalTo: textView.bottomAnchor, constant: 8),
            status.centerXAnchor.constraint(equalTo: vc.view.centerXAnchor),

            row.bottomAnchor.constraint(equalTo: vc.view.safeAreaLayoutGuide.bottomAnchor, constant: -30),
            row.leadingAnchor.constraint(equalTo: vc.view.leadingAnchor, constant: 40),
            row.trailingAnchor.constraint(equalTo: vc.view.trailingAnchor, constant: -40),
            row.heightAnchor.constraint(equalToConstant: 34)
        ])

        window?.rootViewController = vc
        window?.makeKeyAndVisible()

        // C log shim
        g_appDelegate = self
        tvos_set_log(tvos_log_shim)

        log("appleTvRoot - tvOS 27.3 beta 24K5286g root PoC")
        log("GitHub Actions build, press Play on tvOS remote to stop")

        queue.async {
            _ = tvos_run(0)
            self.log("[*] finished - read log above")
        }
        return true
    }
}