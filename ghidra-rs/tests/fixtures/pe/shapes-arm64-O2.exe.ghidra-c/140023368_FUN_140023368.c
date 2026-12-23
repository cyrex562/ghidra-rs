
longlong FUN_140023368(longlong param_1)

{
  code *pcVar1;
  
  if (param_1 == -0x8000000000000000) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)SoftwareBreakpoint(1,0x14002338c);
    (*pcVar1)();
  }
  return -param_1;
}

