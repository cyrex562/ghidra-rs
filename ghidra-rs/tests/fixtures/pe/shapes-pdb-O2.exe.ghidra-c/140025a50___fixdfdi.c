
long64 __cdecl __fixdfdi(double param_1)

{
  uint uVar1;
  long64 lVar2;
  ulonglong uVar3;
  char cVar4;
  ulonglong uVar5;
  
  uVar1 = (uint)((ulonglong)param_1 >> 0x34) & 0x7ff;
  if (uVar1 < 0x3ff) {
    return 0;
  }
  if (uVar1 - 0x43e < 0xffffffc1) {
    lVar2 = -0x8000000000000000;
    if (-1 < (longlong)param_1) {
      lVar2 = 0x7fffffffffffffff;
    }
    return lVar2;
  }
  uVar5 = ((ulonglong)param_1 & 0xfffffffffffff) + 0x10000000000000;
  cVar4 = (char)((ulonglong)param_1 >> 0x34);
  if (uVar1 < 0x433) {
    uVar5 = uVar5 >> (0x33U - cVar4 & 0x3f);
  }
  else {
    uVar5 = uVar5 << (cVar4 + 0xdU & 0x3f);
  }
  uVar3 = -uVar5;
  if (-1 < (longlong)param_1) {
    uVar3 = uVar5;
  }
  return uVar3;
}

