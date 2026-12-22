
/* WARNING: Removing unreachable block (ram,0x0045624c) */
/* WARNING: Removing unreachable block (ram,0x00456538) */
/* WARNING: Removing unreachable block (ram,0x004562c0) */
/* WARNING: Removing unreachable block (ram,0x004563e8) */
/* WARNING: Removing unreachable block (ram,0x004564a0) */
/* WARNING: Removing unreachable block (ram,0x00456384) */

undefined ** FUN_0045624c(uint param_1,ulonglong param_2)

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
      if ((int)param_1 < 0) goto LAB_0045664c;
LAB_00456780:
      return (undefined **)&_LCPI144_4;
    }
  }
  else if (uVar1 < 0x40e231d6) {
    if (uVar1 < 0x40afede0) {
      if (-1 < (int)param_1) {
LAB_0045664c:
        return (undefined **)&_LCPI144_4;
      }
      goto LAB_00456780;
    }
  }
  else {
    if (0x7f7fffff < uVar1) {
      return &_GLOBAL_OFFSET_TABLE_;
    }
    local_res7f3 = param_1;
    FUN_00445438(param_2,local_res7f7);
    uVar1 = (uint)param_2 & 3;
    if (uVar1 < 2) {
      if ((param_2 & 3) != 0) goto LAB_00456780;
    }
    else if (uVar1 != 2) goto LAB_0045664c;
  }
  return (undefined **)&_LCPI144_8;
}

