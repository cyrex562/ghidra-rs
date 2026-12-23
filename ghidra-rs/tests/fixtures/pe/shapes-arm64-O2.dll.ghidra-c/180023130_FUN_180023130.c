
undefined1  [16] FUN_180023130(longlong param_1,longlong param_2)

{
  code *pcVar1;
  undefined1 auVar2 [16];
  
  if (param_1 == 0 && param_2 == -0x8000000000000000) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)SoftwareBreakpoint(1,0x180023158);
    (*pcVar1)();
  }
  auVar2._8_8_ = -(param_2 + (ulonglong)(param_1 != 0));
  auVar2._0_8_ = -param_1;
  return auVar2;
}

