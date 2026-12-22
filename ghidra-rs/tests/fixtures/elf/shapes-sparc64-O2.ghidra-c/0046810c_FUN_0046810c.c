
/* WARNING: Removing unreachable block (ram,0x0046810c) */
/* WARNING: Removing unreachable block (ram,0x00468474) */
/* WARNING: Removing unreachable block (ram,0x00468410) */
/* WARNING: Removing unreachable block (ram,0x00468644) */
/* WARNING: Removing unreachable block (ram,0x0046817c) */

undefined ** FUN_0046810c(uint param_1,ulonglong param_2)

{
  uint uVar1;
  uint local_res7f3;
  undefined1 local_res7f7 [684];
  
  uVar1 = param_1 & 0x7fffffff;
  if (uVar1 < 0x3f490fdb) {
    if (uVar1 < 0x39800000) {
      return (undefined **)&_LCPI228_14;
    }
LAB_004682c8:
    return (undefined **)&_LCPI228_8;
  }
  if (uVar1 < 0x407b53d2) {
    if (0x4016cbe3 < uVar1) {
LAB_0046823c:
      return (undefined **)&_LCPI228_8;
    }
  }
  else {
    if (0x40e231d5 < uVar1) {
      if (0x7f7fffff < uVar1) {
        return &_GLOBAL_OFFSET_TABLE_;
      }
      local_res7f3 = param_1;
      FUN_00445438(param_2,local_res7f7);
      uVar1 = (uint)param_2 & 3;
      if (uVar1 < 2) {
        if ((param_2 & 3) == 0) goto LAB_004682c8;
      }
      else if (uVar1 == 2) goto LAB_0046823c;
      return (undefined **)&_LCPI228_3;
    }
    if (0x40afeddf < uVar1) goto LAB_004682c8;
  }
  return (undefined **)&_LCPI228_3;
}

