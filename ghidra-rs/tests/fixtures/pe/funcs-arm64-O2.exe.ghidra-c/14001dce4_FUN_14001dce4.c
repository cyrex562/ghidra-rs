
undefined1  [16] FUN_14001dce4(ulonglong param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  bool bVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  undefined1 auVar6 [16];
  
  if (param_1 == 0) {
    return ZEXT816(0);
  }
  uVar1 = -param_1;
  if (-1 < (longlong)param_1) {
    uVar1 = param_1;
  }
  uVar5 = LZCOUNT(uVar1);
  uVar4 = uVar1 << (uVar5 & 0x3f);
  bVar3 = (uVar5 & 0x40) == 0;
  uVar2 = uVar4;
  if (bVar3) {
    uVar2 = (uVar1 >> 1) >> ((ulonglong)~(uint)uVar5 & 0x3f);
  }
  uVar1 = 0;
  if (bVar3) {
    uVar1 = uVar4;
  }
  auVar6._0_8_ = uVar1 | 0x8000000000000000;
  auVar6._8_8_ = (ulonglong)
                 ((int)uVar2 + ((uint)uVar5 ^ 0x3f) + 0x3fff | (ushort)(param_1 >> 0x30) & 0x8000) &
                 0xffff;
  return auVar6;
}

