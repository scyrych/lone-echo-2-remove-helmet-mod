helmetmod (release) - hides the Lone Echo 2 helmet/visor frame (OLED burn-in relief)

INSTALL    Close the game, then copy dinput8.dll and helmetmod.ini into ...\ready-at-dawn-lone-echo-2\bin\win10\
UNINSTALL  Delete dinput8.dll, helmetmod.ini and helmetmod.log from bin\win10. Game data is never modified.
TOGGLE     Hold Ctrl+Alt and press F9: high beep = frame hidden, low beep = original rendering.
SETTINGS   helmetmod.ini  (enabled=1|0, skip_fp=<hex> ...)
LOG        helmetmod.log is rewritten on every start; it shows whether the hooks installed ("OK") and the
           number of hidden draws when you toggle.

HOW IT WORKS
  dinput8.dll proxy (the game loads DirectInput from its own folder). On the first DirectInput8Create
  call it patches the Direct3D 12 device / command-list method tables and drops the draw calls whose
  fingerprint (pixel shader + vertex shader + draw size) is listed in skip_fp. Works with Revive/SteamVR.

BUILD      zig cc -target x86_64-windows-gnu -shared -O2 -s -o dinput8.dll helmetmod.c dinput8.def -lkernel32 -luser32

If the frame ever shows up in a scene/state this fingerprint does not cover, the full tool-set with the
shader search (Ctrl+Alt+F10, review F4, save F8) is in ..\lone-echo-2-remove-helmet-mod-full\ (GitHub: lone-echo-2-remove-helmet-mod-full).
