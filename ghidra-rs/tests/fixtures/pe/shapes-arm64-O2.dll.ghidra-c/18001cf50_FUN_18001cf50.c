
undefined1  [16] FUN_18001cf50(ulonglong param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  undefined1 auVar5 [16];
  
  if (param_1 == 0) {
    return ZEXT816(0);
  }
  uVar3 = LZCOUNT(param_1);
  uVar4 = param_1 << (uVar3 & 0x3f);
  uVar1 = uVar4;
  uVar2 = 0;
  if ((uVar3 & 0x40) == 0) {
    uVar1 = (param_1 >> 1) >> ((ulonglong)~(uint)uVar3 & 0x3f);
    uVar2 = uVar4;
  }
  auVar5._0_8_ = uVar2 | 0x8000000000000000;
  auVar5._8_8_ = (ulonglong)((int)uVar1 + ((uint)uVar3 ^ 0x3f) + 0x3fff) & 0xffff;
  return auVar5;
}

