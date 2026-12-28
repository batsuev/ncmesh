# Keep JNI native entrypoints and Kotlin serialization models intact.
-keepclasseswithmembernames class dev.normacore.ncmesh.nativebridge.NcmeshNative {
    native <methods>;
}
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class dev.normacore.ncmesh.model.** {
    *** Companion;
}
-keepclasseswithmembers class dev.normacore.ncmesh.model.** {
    kotlinx.serialization.KSerializer serializer(...);
}
