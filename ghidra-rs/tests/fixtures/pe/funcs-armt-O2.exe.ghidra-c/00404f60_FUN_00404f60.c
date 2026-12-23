
undefined1 * FUN_00404f60(undefined1 *param_1)

{
  uint uVar1;
  uint uVar2;
  undefined1 local_c [4];
  
  uVar1 = ((uint)param_1 & 0x7fffffff) >> 0x17;
  if (uVar1 < 0x96) {
    uVar2 = uVar1 - 0x76;
    if (uVar1 < 0x7f) {
      uVar2 = 1;
    }
    if ((0xffffffffU >> (uVar2 & 0xff) & (uint)param_1) != 0) {
      param_1 = local_c;
    }
  }
  return param_1;
}

