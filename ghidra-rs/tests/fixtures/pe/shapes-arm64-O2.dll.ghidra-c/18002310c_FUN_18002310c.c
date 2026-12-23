
int FUN_18002310c(int param_1)

{
  code *pcVar1;
  
  if (param_1 == -0x80000000) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)SoftwareBreakpoint(1,0x180023130);
    (*pcVar1)();
  }
  return -param_1;
}

