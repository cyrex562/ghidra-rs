
undefined1  [16] FUN_14001cbb4(uint param_1)

{
  uint uVar1;
  undefined1 auVar2 [16];
  
  if (param_1 == 0) {
    return ZEXT816(0);
  }
  uVar1 = (uint)LZCOUNT(param_1) ^ 0x1f;
  auVar2._8_8_ = 0;
  auVar2._0_8_ = ((ulonglong)param_1 << ((ulonglong)(0x34 - uVar1) & 0x3f) ^ 0x10000000000000) +
                 ((ulonglong)uVar1 << 0x34) + 0x3ff0000000000000;
  return auVar2;
}

