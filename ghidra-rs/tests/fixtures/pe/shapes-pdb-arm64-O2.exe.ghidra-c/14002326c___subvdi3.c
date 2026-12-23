
long64 __subvdi3(long64 param_1,long64 param_2)

{
  code *pcVar1;
  
  if (((param_1 - param_2 ^ param_1) & (param_2 ^ param_1)) < 0) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)SoftwareBreakpoint(1,0x140023298);
    (*pcVar1)();
  }
  return param_1 - param_2;
}

