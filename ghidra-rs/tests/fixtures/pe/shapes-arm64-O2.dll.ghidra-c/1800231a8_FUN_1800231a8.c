
void FUN_1800231a8(longlong param_1)

{
  longlong lVar1;
  code *pcVar2;
  
  lVar1 = -param_1;
  if (-1 < param_1) {
    lVar1 = param_1;
  }
  if (lVar1 < 0) {
                    /* WARNING: Does not return */
    pcVar2 = (code *)SoftwareBreakpoint(1,0x1800231c8);
    (*pcVar2)();
  }
  return;
}

