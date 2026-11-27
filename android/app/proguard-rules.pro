# The JNI functions of libclawbula.so are looked up by name
# (Java_com_mrsobakin_clawbula_Clawbula_*); the default rules already keep native
# methods and their class names, this keeps the object's name for sure.
-keep class com.mrsobakin.clawbula.Clawbula { *; }

# libclawbula.so calls this by name for every socket it opens.
-keepclassmembers class com.mrsobakin.clawbula.ClawbulaVpnService { boolean protectSocket(int); }
