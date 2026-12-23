
double trunc(double param_1)

{
  uint uVar1;
  uint uVar2;
  ulonglong uVar3;
  
  uVar2 = (uint)((ulonglong)param_1 >> 0x34) & 0x7ff;
  if (uVar2 < 0x433) {
    uVar1 = uVar2 - 0x3f3;
    if (uVar2 < 0x3ff) {
      uVar1 = 1;
    }
    uVar3 = 0xffffffffffffffff >> ((ulonglong)uVar1 & 0x3f);
    if ((uVar3 & (ulonglong)param_1) != 0) {
      param_1 = (double)((ulonglong)param_1 & (uVar3 ^ 0xffffffffffffffff));
    }
  }
  return param_1;
}

