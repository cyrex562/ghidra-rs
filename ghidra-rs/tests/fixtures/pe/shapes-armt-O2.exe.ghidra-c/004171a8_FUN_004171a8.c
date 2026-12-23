
undefined1 * FUN_004171a8(undefined1 *param_1)

{
  uint uVar1;
  undefined1 local_10 [8];
  
  uVar1 = ((uint)param_1 & 0x7fffffff) >> 0x17;
  if (((uVar1 < 0x96) && (0x7e < uVar1)) &&
     ((~(-1 << (0x16 - ((uint)param_1 >> 0x17) & 0x1f)) & (uint)param_1) != 0)) {
    param_1 = local_10;
  }
  return param_1;
}

