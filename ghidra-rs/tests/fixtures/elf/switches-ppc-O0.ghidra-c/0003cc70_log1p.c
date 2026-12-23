
/* WARNING: Unknown calling convention */

f64 log1p(f64 x)

{
  uint uVar1;
  undefined4 uVar2;
  undefined1 local_2c [28];
  uint local_10;
  uint uStack_c;
  
                    /* Unresolved local var: f64 ln2_hi@[???]
                       Unresolved local var: f64 ln2_lo@[???]
                       Unresolved local var: f64 Lg1@[???]
                       Unresolved local var: f64 Lg2@[???]
                       Unresolved local var: f64 Lg3@[???]
                       Unresolved local var: f64 Lg4@[???]
                       Unresolved local var: f64 Lg5@[???]
                       Unresolved local var: f64 Lg6@[???]
                       Unresolved local var: f64 Lg7@[???]
                       Unresolved local var: u64 ix@[???]
                       Unresolved local var: u32 hx@[???]
                       Unresolved local var: i32 k@[???]
                       Unresolved local var: f64 c@[???]
                       Unresolved local var: f64 f@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 t1@[???]
                       Unresolved local var: f64 hfsq@[???]
                       Unresolved local var: f64 t2@[???]
                       Unresolved local var: f64 R@[???] */
  local_10 = (uint)((ulonglong)x >> 0x20);
  uStack_c = SUB84(x,0);
  if (((longlong)x < 0) || ((ulonglong)x < 0x3fda827a00000000)) {
    if (x == -1.0) {
      uVar1 = 0x10000;
      uStack_c = 0;
LAB_0003cd20:
      return (f64)CONCAT44(uVar1,uStack_c);
    }
    if (0xbfe < local_10 >> 0x14) {
      return (f64)CONCAT44(0x10000,local_10 >> 0x14);
    }
    uStack_c = local_10 >> 0x15 & 0x3ff;
    if (uStack_c < 0x1e5) {
      uVar1 = local_10 & 0x7ff00000;
      if (((ulonglong)x & 0x7ff0000000000000) == 0) {
        return (f64)(CONCAT44(local_2c,local_10 >> 0x15) & 0xffffffff000003ff);
      }
      goto LAB_0003cd20;
    }
    uVar2 = 0xbfd2bec5;
    if ((ulonglong)x < 0xbfd2bec500000000) goto LAB_0003cddc;
  }
  else {
    uVar1 = local_10 >> 0x14;
    if (0x7fe < uVar1) goto LAB_0003cd20;
  }
  uVar2 = 0x43300000;
LAB_0003cddc:
  return (f64)CONCAT44(0x10000,uVar2);
}

