# Keep kotlinx.serialization serializers for crypto and API data models only
-keepattributes *Annotation*, InnerClasses, Signature
-keep,includedescriptorclasses class com.burnbin.app.crypto.**$$serializer { *; }
-keep,includedescriptorclasses class com.burnbin.app.data.**$$serializer { *; }
-keepclassmembers class com.burnbin.app.crypto.** {
    *** Companion;
}
-keepclassmembers class com.burnbin.app.data.** {
    *** Companion;
}
-keepclasseswithmembers class com.burnbin.app.crypto.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keepclasseswithmembers class com.burnbin.app.data.** {
    kotlinx.serialization.KSerializer serializer(...);
}

# Narrow keep rules for ZXing Embedded CaptureActivity (AAR supplies its own consumer rules)
-keep class com.journeyapps.barcodescanner.CaptureActivity { *; }

# Biometric prompt callbacks
-keepclassmembers class * extends androidx.biometric.BiometricPrompt$AuthenticationCallback {
    *;
}
