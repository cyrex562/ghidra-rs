
void FUN_18002305c(ulonglong param_1,ulonglong param_2)

{
  code *pcVar1;
  
  if ((longlong)((param_1 - param_2 ^ param_1) & (param_2 ^ param_1)) < 0) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)SoftwareBreakpoint(1,0x180023088);
    (*pcVar1)();
  }
  return;
}

