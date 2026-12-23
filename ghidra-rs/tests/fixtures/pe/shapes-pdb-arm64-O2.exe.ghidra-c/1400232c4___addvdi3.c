
long64 __addvdi3(long64 param_1,long64 param_2)

{
  ulonglong uVar1;
  code *pcVar2;
  
  uVar1 = param_2 + param_1;
  if ((longlong)((uVar1 ^ param_1) & (uVar1 ^ param_2)) < 0) {
                    /* WARNING: Does not return */
    pcVar2 = (code *)SoftwareBreakpoint(1,0x1400232f0);
    (*pcVar2)();
  }
  return uVar1;
}

