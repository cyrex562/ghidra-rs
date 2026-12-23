
void FUN_1800230e0(uint param_1,uint param_2)

{
  code *pcVar1;
  
  if ((int)((param_2 + param_1 ^ param_1) & (param_2 + param_1 ^ param_2)) < 0) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)SoftwareBreakpoint(1,0x18002310c);
    (*pcVar1)();
  }
  return;
}

