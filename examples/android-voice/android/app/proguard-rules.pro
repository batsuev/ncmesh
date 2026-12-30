# Keep JNI callbacks invoked from libncmesh_voice_android.so
-keep class dev.normacore.ncmesh.voice.nativebridge.VoiceNativeBridge { *; }
-keep interface dev.normacore.ncmesh.voice.nativebridge.VoiceNativeCallback { *; }
