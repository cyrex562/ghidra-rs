
/* WARNING: Unknown calling convention */

f64 round(f64 x)

{
  uint uVar1;
  double dVar2;
  undefined1 local_18 [8];
  undefined1 *local_10;
  
                    /* Unresolved local var: f64 x@[???]
                       Unresolved local var: f64 f64_toint@[???]
                       Unresolved local var: u64 u@[???]
                       Unresolved local var: u64 e@[???]
                       Unresolved local var: f64 y@[???] */
  local_10 = (undefined1 *)((ulonglong)x >> 0x20);
  uVar1 = (uint)local_10 >> 0x14 & 0x7ff;
  if (uVar1 < 0x433) {
    if (uVar1 < 0x3fe) {
      local_10 = local_18;
    }
    else {
      dVar2 = (ABS((double)x) + 4503599627370496.0 + -4503599627370496.0) - ABS((double)x);
      if (dVar2 <= 0.5) {
        uVar1 = (uint)(-0.5 < dVar2);
        if (uVar1 == 0) {
          uVar1 = 0x10000;
        }
      }
      else {
        uVar1 = 0x10000;
      }
      if ((longlong)x < 0) {
        return (f64)CONCAT44(local_10,uVar1);
      }
    }
  }
  return (f64)CONCAT44(local_10,uVar1);
}

