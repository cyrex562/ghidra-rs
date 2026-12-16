
/* WARNING: Unknown calling convention */

f64 hypot(f64 x,f64 y)

{
  double dVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  double dVar4;
  double dVar5;
  f64 fVar6;
  uint local_30;
  int iStack_2c;
  uint local_28;
  
  local_28 = (uint)((ulonglong)x >> 0x20);
  uVar3 = (ulonglong)x & 0xffffffff;
                    /* Unresolved local var: f64 major@[???]
                       Unresolved local var: f64 lower@[???]
                       Unresolved local var: f64 upper@[???]
                       Unresolved local var: f64 scale@[???]
                       Unresolved local var: f64 minor@[???]
                       Unresolved local var: u64 remove_sign@[???] */
  uVar2 = 0x10000;
  if (uVar3 != 0 || (local_28 & 0x7fffffff) != 0x7ff00000) {
    local_30 = (uint)((ulonglong)y >> 0x20);
    iStack_2c = SUB84(y,0);
    uVar3 = (ulonglong)y & 0xffffffff;
    uVar2 = (ulonglong)(iStack_2c == 0 && (local_30 & 0x7fffffff) == 0x7ff00000);
    if (((uVar2 == 0) && (uVar2 = 0x10000, !NAN((double)x))) && (!NAN((double)y))) {
      dVar4 = ABS((double)x);
      dVar5 = ABS((double)y);
      if (dVar5 <= dVar4) {
        dVar1 = dVar4;
      }
      else {
        dVar1 = dVar5;
        dVar5 = dVar4;
      }
      uVar2 = 0x10000;
      if ((dVar5 != 0.0) && (uVar2 = 0x10000, dVar1 - dVar5 != dVar1)) {
        if (dVar1 <= 9.480751908109176e+153) {
          if (1.4916681462400413e-154 <= dVar5) {
                    /* Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 xx@[???]
                       Unresolved local var: f64 rr@[???]
                       Unresolved local var: f64 z@[???] */
            fVar6 = sqrt((f64)(dVar1 * dVar1 + dVar5 * dVar5));
            uVar2 = (ulonglong)fVar6 >> 0x20;
            uVar3 = (ulonglong)fVar6 & 0xffffffff;
          }
          else {
                    /* Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 xx@[???]
                       Unresolved local var: f64 rr@[???]
                       Unresolved local var: f64 z@[???] */
            fVar6 = sqrt((f64)((dVar1 / 4.6841138145405905e-170) * (dVar1 / 4.6841138145405905e-170)
                              + (dVar5 / 4.6841138145405905e-170) *
                                (dVar5 / 4.6841138145405905e-170)));
            uVar2 = (ulonglong)fVar6 >> 0x20;
            uVar3 = (ulonglong)fVar6 & 0xffffffff;
          }
        }
        else {
                    /* Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 xx@[???]
                       Unresolved local var: f64 rr@[???]
                       Unresolved local var: f64 z@[???] */
          fVar6 = sqrt((f64)(dVar1 * 4.6841138145405905e-170 * dVar1 * 4.6841138145405905e-170 +
                            dVar5 * 4.6841138145405905e-170 * dVar5 * 4.6841138145405905e-170));
          uVar2 = (ulonglong)fVar6 >> 0x20;
          uVar3 = (ulonglong)fVar6 & 0xffffffff;
        }
      }
    }
  }
  return (f64)CONCAT44((int)uVar2,(int)uVar3);
}

