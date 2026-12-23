
void FUN_180023088(uint param_1,uint param_2)

{
  code *pcVar1;
  
  if ((int)((param_1 - param_2 ^ param_1) & (param_2 ^ param_1)) < 0) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)SoftwareBreakpoint(1,0x1800230b4);
    (*pcVar1)();
  }
  return;
}

