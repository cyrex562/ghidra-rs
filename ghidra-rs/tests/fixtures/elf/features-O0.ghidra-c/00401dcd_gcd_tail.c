
ulong gcd_tail(uint param_1,int param_2,int param_3)

{
  ulong uVar1;
  
  g_depth = param_3;
  if (param_2 == 0) {
    uVar1 = (ulong)param_1;
  }
  else {
    uVar1 = gcd_tail(param_2,(long)(int)param_1 % (long)param_2 & 0xffffffff,param_3 + 1);
  }
  return uVar1;
}

