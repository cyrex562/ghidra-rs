
ulong64 __cdecl __fixunsdfdi(double param_1)

{
  ulong64 uVar1;
  ulonglong uVar2;
  char cVar3;
  uint uVar4;
  
  uVar4 = (uint)((ulonglong)param_1 >> 0x34) & 0x7ff;
  if (uVar4 < 0x3ff || (longlong)param_1 < 0) {
    return 0;
  }
  uVar1 = 0xffffffffffffffff;
  if (0xffffffbf < uVar4 - 0x43f) {
    uVar2 = ((ulonglong)param_1 & 0xfffffffffffff) + 0x10000000000000;
    cVar3 = (char)((ulonglong)param_1 >> 0x34);
    if (uVar4 < 0x433) {
      return uVar2 >> (0x33U - cVar3 & 0x3f);
    }
    uVar1 = uVar2 << (cVar3 + 0xdU & 0x3f);
  }
  return uVar1;
}

