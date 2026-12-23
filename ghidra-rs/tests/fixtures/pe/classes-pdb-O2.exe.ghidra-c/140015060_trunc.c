
double __cdecl trunc(double param_1)

{
  byte bVar1;
  uint uVar2;
  ulonglong uVar3;
  
  uVar2 = (uint)((ulonglong)param_1 >> 0x34) & 0x7ff;
  if (uVar2 < 0x433) {
    bVar1 = 1;
    if (0x3fe < uVar2) {
      bVar1 = (char)uVar2 + 0xd;
    }
    uVar3 = 0xffffffffffffffff >> (bVar1 & 0x3f);
    if ((uVar3 & (ulonglong)param_1) != 0) {
      param_1 = (double)(~uVar3 & (ulonglong)param_1);
    }
  }
  return param_1;
}

