
long64 __absvdi2(long64 param_1)

{
  longlong lVar1;
  code *pcVar2;
  
  lVar1 = -param_1;
  if (-1 < param_1) {
    lVar1 = param_1;
  }
  if (lVar1 < 0) {
                    /* WARNING: Does not return */
    pcVar2 = (code *)SoftwareBreakpoint(1,0x1400233d8);
    (*pcVar2)();
  }
  return lVar1;
}

