
void FUN_1800230b4(ulonglong param_1,ulonglong param_2)

{
  code *pcVar1;
  
  if ((longlong)((param_2 + param_1 ^ param_1) & (param_2 + param_1 ^ param_2)) < 0) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)SoftwareBreakpoint(1,0x1800230e0);
    (*pcVar1)();
  }
  return;
}

