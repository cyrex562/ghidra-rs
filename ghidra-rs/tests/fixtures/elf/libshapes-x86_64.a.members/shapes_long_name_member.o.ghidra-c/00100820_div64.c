
ulong div64(ulong param_1,ulong param_2)

{
  undefined1 auVar1 [16];
  
  if (param_2 == 0) {
    return 0;
  }
  if ((param_1 | param_2) >> 0x20 == 0) {
    return (param_1 & 0xffffffff) / (param_2 & 0xffffffff);
  }
  auVar1._8_8_ = (long)(int)(param_1 >> 0x20) >> 0x1f;
  auVar1._0_8_ = param_1;
  return SUB168(auVar1 / SEXT816((long)param_2),0);
}

