
/* WARNING: Removing unreachable block (ram,0x004441a8) */
/* WARNING: Removing unreachable block (ram,0x0044453c) */
/* WARNING: Removing unreachable block (ram,0x00444534) */
/* WARNING: Removing unreachable block (ram,0x00444464) */
/* WARNING: Removing unreachable block (ram,0x00444410) */
/* WARNING: Removing unreachable block (ram,0x0044421c) */
/* WARNING: Removing unreachable block (ram,0x00444434) */

undefined ** FUN_004441a8(uint param_1,ulonglong param_2)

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
code_r0x00444484:
      return (undefined **)&_LCPI110_5;
    }
  }
  else {
    if (0x40e231d5 < uVar1) {
      if (0x7f7fffff < uVar1) {
        return &_GLOBAL_OFFSET_TABLE_;
      }
      local_res7f3 = param_1;
      FUN_00445438(param_2,local_res7f7);
      if ((param_2 & 1) == 0) {
        return &_GLOBAL_OFFSET_TABLE_;
      }
      return (undefined **)&_LCPI110_6;
    }
    if (0x40afeddf < uVar1) goto code_r0x00444484;
  }
  return (undefined **)&_LCPI110_6;
}

