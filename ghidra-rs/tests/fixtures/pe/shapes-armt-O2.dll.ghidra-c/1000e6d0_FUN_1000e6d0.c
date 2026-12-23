
undefined1 * FUN_1000e6d0(undefined1 *param_1)

{
  uint uVar1;
  undefined1 local_c [4];
  
  uVar1 = ((uint)param_1 & 0x7fffffff) >> 0x17;
  if ((uVar1 < 0x96) && (uVar1 < 0x7e)) {
    param_1 = local_c;
  }
  return param_1;
}

