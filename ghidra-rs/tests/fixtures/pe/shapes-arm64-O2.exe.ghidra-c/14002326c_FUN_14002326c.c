
void FUN_14002326c(ulonglong param_1,ulonglong param_2)

{
  code *pcVar1;
  
  if ((longlong)((param_1 - param_2 ^ param_1) & (param_2 ^ param_1)) < 0) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)SoftwareBreakpoint(1,0x140023298);
    (*pcVar1)();
  }
  return;
}

