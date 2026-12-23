
/* WARNING: Unknown calling convention */

f64 log10_f64(f64 x_)

{
  uint uVar1;
  uint local_10;
  undefined4 uStack_c;
  
                    /* Unresolved local var: f64 x@[???]
                       Unresolved local var: f64 ivln10hi@[???]
                       Unresolved local var: f64 ivln10lo@[???]
                       Unresolved local var: f64 log10_2hi@[???]
                       Unresolved local var: f64 log10_2lo@[???]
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
                       Unresolved local var: f64 hi@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 t1@[???]
                       Unresolved local var: f64 t2@[???]
                       Unresolved local var: f64 R@[???]
                       Unresolved local var: f64 dk@[???]
                       Unresolved local var: f64 lo@[???]
                       Unresolved local var: f64 val_hi@[???]
                       Unresolved local var: f64 y@[???]
                       Unresolved local var: f64 ww@[???]
                       Unresolved local var: f64 val_lo@[???] */
  uStack_c = SUB84(x_,0);
  if ((-1 < (longlong)x_) && (uVar1 = (uint)((ulonglong)x_ >> 0x34), uVar1 != 0)) {
    if (uVar1 < 0x7ff) {
      if (x_ != 1.0) {
        return 1.39067116189079e-309;
      }
      uVar1 = 0x10000;
    }
    return (f64)CONCAT44(uVar1,uStack_c);
  }
  if ((double)x_ == 0.0) {
    return (f64)CONCAT44(0x10000,uStack_c);
  }
  if (((ulonglong)x_ & 0x8000000000000000) == 0) {
    return 1.39067116189079e-309;
  }
  return (f64)CONCAT44(0x10000,uStack_c);
}

