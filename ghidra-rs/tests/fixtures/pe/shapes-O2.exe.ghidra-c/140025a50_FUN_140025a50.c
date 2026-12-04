
ulonglong FUN_140025a50(ulonglong param_1)

{
  uint uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  char cVar4;
  
  uVar1 = (uint)(param_1 >> 0x34) & 0x7ff;
  if (uVar1 < 0x3ff) {
    return 0;
  }
  if (uVar1 - 0x43e < 0xffffffc1) {
    uVar2 = 0x8000000000000000;
    if (-1 < (longlong)param_1) {
      uVar2 = 0x7fffffffffffffff;
    }
    return uVar2;
  }
  uVar2 = (param_1 & 0xfffffffffffff) + 0x10000000000000;
  cVar4 = (char)(param_1 >> 0x34);
  if (uVar1 < 0x433) {
    uVar2 = uVar2 >> (0x33U - cVar4 & 0x3f);
  }
  else {
    uVar2 = uVar2 << (cVar4 + 0xdU & 0x3f);
  }
  uVar3 = -uVar2;
  if (-1 < (longlong)param_1) {
    uVar3 = uVar2;
  }
  return uVar3;
}

