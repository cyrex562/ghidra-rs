
/* WARNING: Removing unreachable block (ram,0x0026526c) */
/* WARNING: Removing unreachable block (ram,0x002655d4) */
/* WARNING: Removing unreachable block (ram,0x00265570) */
/* WARNING: Removing unreachable block (ram,0x002657a4) */
/* WARNING: Removing unreachable block (ram,0x002652dc) */

undefined ** FUN_0026526c(uint param_1,ulonglong param_2)

{
  uint uVar1;
  uint local_res7f3;
  undefined1 local_res7f7 [684];
  
  uVar1 = param_1 & 0x7fffffff;
  if (uVar1 < 0x3f490fdb) {
    if (uVar1 < 0x39800000) {
      return (undefined **)&_LCPI228_14;
    }
LAB_00265428:
    return (undefined **)&_LCPI228_8;
  }
  if (uVar1 < 0x407b53d2) {
    if (0x4016cbe3 < uVar1) {
LAB_0026539c:
      return (undefined **)&_LCPI228_8;
    }
  }
  else {
    if (0x40e231d5 < uVar1) {
      if (0x7f7fffff < uVar1) {
        return &_GLOBAL_OFFSET_TABLE_;
      }
      local_res7f3 = param_1;
      FUN_00242598(param_2,local_res7f7);
      uVar1 = (uint)param_2 & 3;
      if (uVar1 < 2) {
        if ((param_2 & 3) == 0) goto LAB_00265428;
      }
      else if (uVar1 == 2) goto LAB_0026539c;
      return (undefined **)&_LCPI228_3;
    }
    if (0x40afeddf < uVar1) goto LAB_00265428;
  }
  return (undefined **)&_LCPI228_3;
}

