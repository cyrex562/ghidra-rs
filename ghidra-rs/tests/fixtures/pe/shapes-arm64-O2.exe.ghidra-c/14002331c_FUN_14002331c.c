
int FUN_14002331c(int param_1)

{
  code *pcVar1;
  
  if (param_1 == -0x80000000) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)SoftwareBreakpoint(1,0x140023340);
    (*pcVar1)();
  }
  return -param_1;
}

