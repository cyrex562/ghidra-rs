
int __absvsi2(int param_1)

{
  int iVar1;
  code *pcVar2;
  
  iVar1 = -param_1;
  if (-1 < param_1) {
    iVar1 = param_1;
  }
  if (iVar1 < 0) {
                    /* WARNING: Does not return */
    pcVar2 = (code *)SoftwareBreakpoint(1,0x1400233f8);
    (*pcVar2)();
  }
  return iVar1;
}

