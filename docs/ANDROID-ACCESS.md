# Connect Android Access

`ucli android-access start` starts the read-only helper of [Android Access](https://github.com/GoreeCloud/android-access) on one phone connected by USB. Run it when the app shows step 3 of "Connect your computer".

1. It looks for exactly one phone. It refuses network connections, several phones, or a phone that has not accepted USB debugging.
2. It reads the installed app and checks its signing certificate. The helper runs with ADB's rights, so an app from another maker is never started.
3. It asks for the code on the phone's screen and hands it to the helper through its input, never on a command line.
4. It waits. The person answers on the phone, and the phone decides what is read, for how long and when it stops. Ctrl+C or closing the terminal stops the helper too.

The result is JSON with `connected`, `ended` and `message`. It never holds the code, the phone's serial number or anything that was read.

**Limits**

- It needs `adb` from the Android SDK platform tools, found through `ANDROID_HOME`, `~/Android/Sdk` or `PATH`.
- Android checks the app's signature when it is installed. This command reads whose certificate it was. It does not repeat Android's check.
- An emulator is used only when no phone is connected, and then the certificate is not checked.
- It is for one person at one terminal. It is not offered through Mesh, and a remote call must not start it.
