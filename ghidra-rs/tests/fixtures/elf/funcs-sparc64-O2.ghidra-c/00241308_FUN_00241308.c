
/* WARNING: Removing unreachable block (ram,0x00241308) */
/* WARNING: Removing unreachable block (ram,0x0024169c) */
/* WARNING: Removing unreachable block (ram,0x00241694) */
/* WARNING: Removing unreachable block (ram,0x002415c4) */
/* WARNING: Removing unreachable block (ram,0x00241570) */
/* WARNING: Removing unreachable block (ram,0x0024137c) */
/* WARNING: Removing unreachable block (ram,0x00241594) */

undefined ** FUN_00241308(uint param_1,ulonglong param_2)

{
  uint uVar1;
  uint local_res7f3;
  undefined1 local_res7f7 [684];
  
  uVar1 = param_1 & 0x7fffffff;
  if (uVar1 < 0x3f490fdb) {
    if (0x397fffff < uVar1) {
      return (undefined **)&_LCPI110_5;
    }
    if (uVar1 < 0x800000) {
      return (undefined **)&_LCPI110_12;
    }
    return (undefined **)&_LCPI110_11;
  }
  if (uVar1 < 0x407b53d2) {
    if (0x4016cbe3 < uVar1) {
code_r0x002415e4:
      return (undefined **)&_LCPI110_5;
    }
  }
  else {
    if (0x40e231d5 < uVar1) {
      if (0x7f7fffff < uVar1) {
        return &_GLOBAL_OFFSET_TABLE_;
      }
      local_res7f3 = param_1;
      FUN_00242598(param_2,local_res7f7);
      if ((param_2 & 1) == 0) {
        return &_GLOBAL_OFFSET_TABLE_;
      }
      return (undefined **)&_LCPI110_6;
    }
    if (0x40afeddf < uVar1) goto code_r0x002415e4;
  }
  return (undefined **)&_LCPI110_6;
}

