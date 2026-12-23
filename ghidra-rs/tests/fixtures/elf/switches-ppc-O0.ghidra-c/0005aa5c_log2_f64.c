
/* WARNING: Unknown calling convention */

f64 log2_f64(f64 x_)

{
  int iVar1;
  ulonglong uVar2;
  uint local_10;
  int iStack_c;
  
  local_10 = (uint)((ulonglong)x_ >> 0x20);
                    /* Unresolved local var: f64 x@[???]
                       Unresolved local var: f64 ivln2hi@[???]
                       Unresolved local var: f64 ivln2lo@[???]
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
                       Unresolved local var: f64 f@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: u64 hii@[???]
                       Unresolved local var: f64 hfsq@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 hi@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 t1@[???]
                       Unresolved local var: f64 t2@[???]
                       Unresolved local var: f64 R@[???]
                       Unresolved local var: f64 val_hi@[???]
                       Unresolved local var: f64 lo@[???]
                       Unresolved local var: f64 y@[???]
                       Unresolved local var: f64 ww@[???]
                       Unresolved local var: f64 val_lo@[???] */
  uVar2 = (ulonglong)local_10;
  iStack_c = SUB84(x_,0);
  if ((-1 < (longlong)x_) && (local_10 = local_10 >> 0x14, local_10 != 0)) {
    if (local_10 < 0x7ff) {
      iVar1 = -0x3ff;
      if ((uVar2 != 0x3ff00000) || (uVar2 = 0x3ff00000, iStack_c != 0)) goto LAB_0005ab08;
      local_10 = 0x10000;
    }
    return (f64)CONCAT44(local_10,iStack_c);
  }
  if ((double)x_ == 0.0) {
    return (f64)CONCAT44(0x10000,iStack_c);
  }
  if (((ulonglong)x_ & 0x8000000000000000) != 0) {
    return (f64)CONCAT44(0x10000,iStack_c);
  }
  iVar1 = -0x435;
  uVar2 = (ulonglong)((double)x_ * 18014398509481984.0) >> 0x20;
LAB_0005ab08:
  return (f64)-(double)CONCAT44(iVar1 + (int)((uVar2 + 0x95f62 & 0xffffffff) >> 0x14),0x43300000);
}

