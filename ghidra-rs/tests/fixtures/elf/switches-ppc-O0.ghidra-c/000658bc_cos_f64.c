
/* WARNING: Unknown calling convention */

f64 cos_f64(f64 x)

{
  uint uVar1;
  ulonglong uVar2;
  f64 in_stack_ffffffd8;
  uint local_20;
  f64 local_18 [3];
  
  local_20 = (uint)((ulonglong)x >> 0x20);
                    /* Unresolved local var: f64[2] y@[???]
                       Unresolved local var: u64 ix@[???]
                       Unresolved local var: i32 n@[???] */
  uVar2 = (ulonglong)local_20;
  if ((local_20 & 0x7fffffff) < 0x3fe921fc) {
    uVar2 = 0x3e46a09e;
    if ((local_20 & 0x7fffffff) < 0x3e46a09e) {
      uVar1 = 0x10000;
    }
    else {
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 hz@[???]
                       Unresolved local var: f64 zs@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 w@[???] */
      uVar1 = 0x10000;
    }
  }
  else {
    uVar1 = local_20 >> 0x14 & 0x7ff;
    if (uVar1 < 0x7ff) {
      uVar1 = rem_pio2(in_stack_ffffffd8,(f64 (*) [2])local_18);
      uVar1 = uVar1 & 3;
      if (uVar1 < 2) {
        if (uVar1 == 0) {
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 zs@[???]
                       Unresolved local var: f64 hz@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 w@[???] */
          uVar1 = 0x10000;
        }
        else {
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 v@[???]
                       Unresolved local var: f64 r@[???] */
          uVar1 = 0x10000;
        }
      }
      else if (uVar1 == 2) {
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 zs@[???]
                       Unresolved local var: f64 hz@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 w@[???] */
        uVar1 = 0x10000;
      }
      else {
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 v@[???]
                       Unresolved local var: f64 r@[???] */
        uVar1 = 0x10000;
      }
    }
  }
  return (f64)CONCAT44(uVar1,(int)uVar2);
}

