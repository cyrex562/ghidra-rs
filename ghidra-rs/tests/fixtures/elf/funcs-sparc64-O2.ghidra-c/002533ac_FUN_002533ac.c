
/* WARNING: Removing unreachable block (ram,0x002533ac) */
/* WARNING: Removing unreachable block (ram,0x00253698) */
/* WARNING: Removing unreachable block (ram,0x00253420) */
/* WARNING: Removing unreachable block (ram,0x00253548) */
/* WARNING: Removing unreachable block (ram,0x00253600) */
/* WARNING: Removing unreachable block (ram,0x002534e4) */

undefined ** FUN_002533ac(uint param_1,ulonglong param_2)

{
  uint uVar1;
  uint local_res7f3;
  undefined1 local_res7f7 [684];
  
  uVar1 = param_1 & 0x7fffffff;
  if (uVar1 < 0x3f490fdb) {
    if (0x397fffff < uVar1) {
      return (undefined **)&_LCPI144_8;
    }
    if (uVar1 < 0x800000) {
      return (undefined **)&_LCPI144_16;
    }
    return (undefined **)&_LCPI144_15;
  }
  if (uVar1 < 0x407b53d2) {
    if (uVar1 < 0x4016cbe4) {
      if ((int)param_1 < 0) goto LAB_002537ac;
LAB_002538e0:
      return (undefined **)&_LCPI144_4;
    }
  }
  else if (uVar1 < 0x40e231d6) {
    if (uVar1 < 0x40afede0) {
      if (-1 < (int)param_1) {
LAB_002537ac:
        return (undefined **)&_LCPI144_4;
      }
      goto LAB_002538e0;
    }
  }
  else {
    if (0x7f7fffff < uVar1) {
      return &_GLOBAL_OFFSET_TABLE_;
    }
    local_res7f3 = param_1;
    FUN_00242598(param_2,local_res7f7);
    uVar1 = (uint)param_2 & 3;
    if (uVar1 < 2) {
      if ((param_2 & 3) != 0) goto LAB_002538e0;
    }
    else if (uVar1 != 2) goto LAB_002537ac;
  }
  return (undefined **)&_LCPI144_8;
}

