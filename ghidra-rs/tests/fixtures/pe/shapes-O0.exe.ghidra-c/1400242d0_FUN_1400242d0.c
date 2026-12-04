
ulonglong FUN_1400242d0(ulonglong param_1)

{
  ulonglong uVar1;
  char cVar2;
  uint uVar3;
  
  uVar3 = (uint)(param_1 >> 0x34) & 0x7ff;
  if (uVar3 < 0x3ff || (longlong)param_1 < 0) {
    return 0;
  }
  uVar1 = 0xffffffffffffffff;
  if (0xffffffbf < uVar3 - 0x43f) {
    uVar1 = (param_1 & 0xfffffffffffff) + 0x10000000000000;
    cVar2 = (char)(param_1 >> 0x34);
    if (uVar3 < 0x433) {
      return uVar1 >> (0x33U - cVar2 & 0x3f);
    }
    uVar1 = uVar1 << (cVar2 + 0xdU & 0x3f);
  }
  return uVar1;
}

