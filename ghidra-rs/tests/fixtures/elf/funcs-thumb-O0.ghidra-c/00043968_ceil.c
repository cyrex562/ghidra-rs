
/* WARNING: Unknown calling convention */

f64 ceil(f64 x)

{
  uint uVar1;
  uint uVar2;
  f64 fVar3;
  double dVar4;
  double dVar5;
  
                    /* Unresolved local var: f64 C@[???]
                       Unresolved local var: u64 u@[???]
                       Unresolved local var: u64 e@[???]
                       Unresolved local var: f64 y@[???] */
  uVar1 = (uint)((ulonglong)x >> 0x20);
  uVar2 = (uVar1 & 0x7fffffff) >> 0x14;
  if (((double)x != 0.0) && (uVar2 < 0x433)) {
    dVar5 = (double)x + DAT_00043a10 + DAT_00043a08;
    if (uVar1 < 0x80000000) {
      dVar5 = (double)x + DAT_00043a08 + DAT_00043a10;
    }
    if (uVar2 < 0x3ff) {
      fVar3 = DAT_00043a18;
      if (-1 < (longlong)x) {
        fVar3 = 1.0;
      }
      return fVar3;
    }
    dVar4 = (double)x + (dVar5 - (double)x);
    if (0.0 <= dVar5 - (double)x) {
      return (f64)dVar4;
    }
    x = (f64)(dVar4 + 1.0);
  }
  return x;
}

