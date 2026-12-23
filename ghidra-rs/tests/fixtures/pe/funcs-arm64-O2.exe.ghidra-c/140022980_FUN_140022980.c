
void FUN_140022980(uint param_1,uint param_2)

{
  code *pcVar1;
  
  if ((int)((param_2 + param_1 ^ param_1) & (param_2 + param_1 ^ param_2)) < 0) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)SoftwareBreakpoint(1,0x1400229ac);
    (*pcVar1)();
  }
  return;
}

