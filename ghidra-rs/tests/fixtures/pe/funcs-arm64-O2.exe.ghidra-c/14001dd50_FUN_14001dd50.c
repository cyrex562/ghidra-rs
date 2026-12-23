
undefined1  [16] FUN_14001dd50(uint param_1)

{
  uint uVar1;
  uint uVar2;
  undefined1 auVar3 [16];
  
  if (param_1 == 0) {
    return ZEXT816(0);
  }
  uVar1 = -param_1;
  if (-1 < (int)param_1) {
    uVar1 = param_1;
  }
  uVar2 = (uint)LZCOUNT(uVar1) | 0x20;
  auVar3._0_8_ = (ulonglong)uVar1 << uVar2 | 0x8000000000000000;
  auVar3._8_8_ = (ulonglong)
                 (((uint)LZCOUNT(uVar1) ^ 0x1f) + 0x3fff + ((uVar1 >> 1) >> (uVar2 ^ 0x3f)) |
                 (param_1 >> 0x1f) << 0xf) & 0xffff;
  return auVar3;
}

