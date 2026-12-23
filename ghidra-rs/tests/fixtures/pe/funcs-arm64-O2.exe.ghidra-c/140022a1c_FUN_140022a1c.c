
longlong FUN_140022a1c(ulonglong param_1,ulonglong param_2)

{
  code *pcVar1;
  ulonglong uVar2;
  
  uVar2 = (longlong)param_2 >> 0x3f;
  if ((longlong)((param_2 ^ uVar2) - (uVar2 + ((param_1 ^ uVar2) < uVar2))) < 0) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)SoftwareBreakpoint(1,0x140022a48);
    (*pcVar1)();
  }
  return (param_1 ^ uVar2) - uVar2;
}

