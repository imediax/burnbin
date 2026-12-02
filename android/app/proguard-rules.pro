# Keep AndroidViewModel 1-arg Application constructor used by AndroidViewModelFactory reflection
-keep class com.burnbin.app.ui.main.BurnBinViewModel {
    public <init>(android.app.Application);
}

# Keep kotlinx.serialization serializers for crypto, API, and chunked manifest models
-keepattributes *Annotation*, InnerClasses, Signature
-keep,includedescriptorclasses class com.burnbin.app.crypto.**$$serializer { *; }
-keep,includedescriptorclasses class com.burnbin.app.data.**$$serializer { *; }
-keep,includedescriptorclasses class com.burnbin.app.ui.main.ChunkedSecretManifest$$serializer { *; }
-keepclassmembers class com.burnbin.app.crypto.** {
    *** Companion;
}
-keepclassmembers class com.burnbin.app.data.** {
    *** Companion;
}
-keepclassmembers class com.burnbin.app.ui.main.ChunkedSecretManifest {
    *** Companion;
}
-keepclasseswithmembers class com.burnbin.app.crypto.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keepclasseswithmembers class com.burnbin.app.data.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keepclasseswithmembers class com.burnbin.app.ui.main.ChunkedSecretManifest {
    kotlinx.serialization.KSerializer serializer(...);
}

# Narrow keep rules for ZXing Embedded CaptureActivity (AAR supplies its own consumer rules)
-keep class com.journeyapps.barcodescanner.CaptureActivity { *; }

# Biometric prompt callbacks
-keepclassmembers class * extends androidx.biometric.BiometricPrompt$AuthenticationCallback {
    *;
}
