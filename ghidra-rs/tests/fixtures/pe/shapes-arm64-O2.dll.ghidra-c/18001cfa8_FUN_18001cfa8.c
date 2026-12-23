
undefined1  [16] FUN_18001cfa8(uint param_1)

{
  uint uVar1;
  undefined1 auVar2 [16];
  
  if (param_1 == 0) {
    return ZEXT816(0);
  }
  uVar1 = (uint)LZCOUNT(param_1) | 0x20;
  auVar2._0_8_ = (ulonglong)param_1 << uVar1 | 0x8000000000000000;
  auVar2._8_8_ = (ulonglong)
                 (((uint)LZCOUNT(param_1) ^ 0x1f) + 0x3fff + ((param_1 >> 1) >> (uVar1 ^ 0x3f))) &
                 0xffff;
  return auVar2;
}

