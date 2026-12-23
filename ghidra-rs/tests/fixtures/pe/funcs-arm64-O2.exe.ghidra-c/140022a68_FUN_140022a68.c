
void FUN_140022a68(int param_1)

{
  int iVar1;
  code *pcVar2;
  
  iVar1 = -param_1;
  if (-1 < param_1) {
    iVar1 = param_1;
  }
  if (iVar1 < 0) {
                    /* WARNING: Does not return */
    pcVar2 = (code *)SoftwareBreakpoint(1,0x140022a88);
    (*pcVar2)();
  }
  return;
}

