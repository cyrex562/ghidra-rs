
void FUN_1800231c8(int param_1)

{
  int iVar1;
  code *pcVar2;
  
  iVar1 = -param_1;
  if (-1 < param_1) {
    iVar1 = param_1;
  }
  if (iVar1 < 0) {
                    /* WARNING: Does not return */
    pcVar2 = (code *)SoftwareBreakpoint(1,0x1800231e8);
    (*pcVar2)();
  }
  return;
}

