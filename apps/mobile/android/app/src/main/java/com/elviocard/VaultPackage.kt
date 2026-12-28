package com.elviocard

import com.facebook.react.BaseReactPackage
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.module.model.ReactModuleInfo
import com.facebook.react.module.model.ReactModuleInfoProvider

class VaultPackage : BaseReactPackage() {
  override fun getModule(name: String, reactContext: ReactApplicationContext) =
      if (name == "LocalVault") VaultModule(reactContext) else null

  override fun getReactModuleInfoProvider() = ReactModuleInfoProvider {
    mapOf("LocalVault" to ReactModuleInfo(
        "LocalVault", VaultModule::class.java.name,
        canOverrideExistingModule = false, needsEagerInit = false,
        isCxxModule = false, isTurboModule = false))
  }
}