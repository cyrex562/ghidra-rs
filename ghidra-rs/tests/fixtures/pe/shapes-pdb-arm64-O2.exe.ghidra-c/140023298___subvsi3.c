
int __subvsi3(int param_1,int param_2)

{
  code *pcVar1;
  
  if (((param_1 - param_2 ^ param_1) & (param_2 ^ param_1)) < 0) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)SoftwareBreakpoint(1,0x1400232c4);
    (*pcVar1)();
  }
  return param_1 - param_2;
}

