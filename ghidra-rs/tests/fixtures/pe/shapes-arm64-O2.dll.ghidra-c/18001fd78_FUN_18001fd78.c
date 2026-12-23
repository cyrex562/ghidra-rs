
ulonglong FUN_18001fd78(ulonglong param_1)

{
  ulonglong uVar1;
  uint uVar2;
  uint uVar3;
  
  uVar1 = 0;
  if ((-1 < (longlong)param_1) &&
     (uVar3 = (uint)(param_1 >> 0x20), uVar2 = uVar3 >> 0x14 & 0x7ff, 0x3fe < uVar2)) {
    if (0xffffffbf < uVar2 - 0x43f) {
      uVar1 = param_1 & 0xfffffffffffff | 0x10000000000000;
      uVar3 = uVar3 >> 0x14;
      if (uVar2 < 0x433) {
        return uVar1 >> ((ulonglong)(0x33 - uVar3) & 0x3f);
      }
      return uVar1 << ((ulonglong)(uVar3 + 0xd) & 0x3f);
    }
    uVar1 = 0xffffffffffffffff;
  }
  return uVar1;
}

