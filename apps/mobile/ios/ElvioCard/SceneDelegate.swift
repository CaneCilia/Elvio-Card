import React
import React_RCTAppDelegate
import ReactAppDependencyProvider
import UIKit

class SceneDelegate: RCTDefaultReactNativeFactoryDelegate, UIWindowSceneDelegate {
  var window: UIWindow?
  var reactNativeFactory: RCTReactNativeFactory?
  private let privacyCover = UIView()

  func scene(
    _ scene: UIScene,
    willConnectTo session: UISceneSession,
    options connectionOptions: UIScene.ConnectionOptions
  ) {
    guard let windowScene = scene as? UIWindowScene else {
      return
    }

    dependencyProvider = RCTAppDependencyProvider()
    reactNativeFactory = RCTReactNativeFactory(delegate: self)
    window = UIWindow(windowScene: windowScene)

    #if DEBUG
    let devMenuConfiguration = RCTDevMenuConfiguration(
      devMenuEnabled: true,
      shakeGestureEnabled: true,
      keyboardShortcutsEnabled: true
    )
    reactNativeFactory?.devMenuConfiguration = devMenuConfiguration
    #endif

    reactNativeFactory?.startReactNative(
      withModuleName: "ElvioCard",
      in: window,
      connectionOptions: connectionOptions
    )
    privacyCover.backgroundColor = .black
    privacyCover.autoresizingMask = [.flexibleWidth, .flexibleHeight]
    privacyCover.accessibilityViewIsModal = true
  }

  func sceneWillResignActive(_ scene: UIScene) {
    coverPreview()
  }

  func sceneDidEnterBackground(_ scene: UIScene) {
    coverPreview()
  }

  private func coverPreview() {
    guard let window else { return }
    // Cover the native window synchronously, even when the JS thread is busy.
    privacyCover.frame = window.bounds
    window.addSubview(privacyCover)
    window.endEditing(true)
  }

  func sceneDidBecomeActive(_ scene: UIScene) {
    privacyCover.removeFromSuperview()
  }

  func scene(_ scene: UIScene, openURLContexts URLContexts: Set<UIOpenURLContext>) {
    RCTLinkingManager.scene(scene, openURLContexts: URLContexts)
  }

  func scene(_ scene: UIScene, continue userActivity: NSUserActivity) {
    RCTLinkingManager.scene(scene, continue: userActivity)
  }

  override func bundleURL() -> URL? {
    #if DEBUG
    RCTBundleURLProvider.sharedSettings().jsBundleURL(forBundleRoot: "index")
    #else
    Bundle.main.url(forResource: "main", withExtension: "jsbundle")
    #endif
  }
}
