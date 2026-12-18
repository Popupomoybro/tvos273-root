import UIKit

private weak var g_appDelegate: AppDelegate?

private func tvosLogShim(_ line: UnsafePointer<CChar>?) {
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

    func log(_ s: String) {
        DispatchQueue.main.async {
            self.textView.text += s + "\n"
            let ns = self.textView.text as NSString
            self.textView.scrollRangeToVisible(NSRange(location: ns.length, length: 0))
        }
    }

    func application(_ application: UIApplication,
                     didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {

        window = UIWindow(frame: UIScreen.main.bounds)
        let vc = UIViewController()
        vc.view.backgroundColor = .black

        textView.frame = vc.view.bounds
        textView.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        textView.backgroundColor = .black
        textView.textColor = .green
#if !os(tvOS)
        textView.isEditable = false
#endif
        textView.isSelectable = false
        textView.font = UIFont.monospacedSystemFont(ofSize: 11, weight: .regular)
        textView.text = ""
        vc.view.addSubview(textView)

        window?.rootViewController = vc
        window?.makeKeyAndVisible()

        // C log shim (global, context-free function - C callable)
        g_appDelegate = self
        tvos_set_log(tvosLogShim)

        log("appleTvRoot - tvOS 27.3 beta 24K5286g root PoC")
        log("github actions build, press Play on tvOS remote to stop")

        queue.async {
            _ = tvos_run(0)
            self.log("[*] finished - read log above")
        }
        return true
    }
}