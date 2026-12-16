
/* WARNING: Unknown calling convention */

f64 floor(f64 x)

{
  uint uVar1;
  uint in__r4;
  double dVar2;
  uint local_10;
  
  local_10 = 0x10000;
                    /* Unresolved local var: f64 C@[???]
                       Unresolved local var: u64 u@[???]
                       Unresolved local var: u64 e@[???]
                       Unresolved local var: f64 y@[???] */
  if ((double)x != 0.0) {
    local_10 = (uint)((ulonglong)x >> 0x20);
    uVar1 = local_10 >> 0x14;
    in__r4 = uVar1 & 0x7ff;
    if (in__r4 < 0x433) {
      if ((longlong)x < 0) {
        dVar2 = (double)x + -4503599627370496.0 + 4503599627370496.0;
      }
      else {
        dVar2 = (double)x + 4503599627370496.0 + -4503599627370496.0;
      }
      if (in__r4 < 0x3ff) {
        if ((~local_10 & 0x80000000) == 0) {
          return (f64)(CONCAT44(&DAT_00010288,uVar1) & 0xffffffff000007ff);
        }
        return (f64)(CONCAT44(&DAT_00010170,uVar1) & 0xffffffff000007ff);
      }
      local_10 = 0x10000;
      if (0.0 < dVar2 - (double)x) {
        local_10 = 0x10000;
      }
    }
  }
  return (f64)CONCAT44(local_10,in__r4);
}

