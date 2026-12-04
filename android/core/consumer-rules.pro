# JNA + UniFFI generated bindings are accessed reflectively.
-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-keep class dev.meshdrop.engine.** { *; }
-dontwarn java.awt.**
