
/* WARNING: Unknown calling convention */

f64 exp2_f64(f64 x)

{
  uint uVar1;
  double *pdVar2;
  double dVar3;
  f64 fVar4;
  double dVar5;
  
                    /* Unresolved local var: u32 tblsiz@[???]
                       Unresolved local var: f64 redux@[???]
                       Unresolved local var: f64 P1@[???]
                       Unresolved local var: f64 P2@[???]
                       Unresolved local var: f64 P3@[???]
                       Unresolved local var: f64 P4@[???]
                       Unresolved local var: f64 P5@[???]
                       Unresolved local var: u64 ux@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: u32 i_0@[???]
                       Unresolved local var: f64 uf@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: u32 k@[???]
                       Unresolved local var: i32 ik@[???]
                       Unresolved local var: f64 t@[???]
                       Unresolved local var: f64 r@[???] */
  if (NAN((double)x)) {
    return DAT_00044890;
  }
  uVar1 = (uint)((ulonglong)x >> 0x20) & 0x7fffffff;
  if (uVar1 < 0x408ff000) {
    if (uVar1 < 0x3c900000) {
      return (f64)((double)x + 1.0);
    }
  }
  else {
    if ((-1 < (longlong)x) && (0x408fffff < uVar1)) {
      return (f64)((double)x * DAT_000448f0);
    }
    if (0x7fefffff < uVar1) {
      return (f64)(-1.0 / (double)x);
    }
    if (((longlong)x < 0) && ((double)x <= DAT_000448a8)) {
      return 0.0;
    }
  }
  uVar1 = SUB84((double)x + DAT_000448b8,0) + 0x80;
  pdVar2 = (double *)(DAT_000448f8 + 0x44838 + (uVar1 & 0xff) * 0x10);
  dVar3 = *pdVar2;
  dVar5 = ((double)x - ((double)x + DAT_000448b8 + DAT_000448c0)) - pdVar2[1];
  fVar4 = ldexp__func_38((f64)(dVar3 + dVar3 * dVar5 *
                                       (DAT_000448e8 +
                                       dVar5 * (DAT_000448e0 +
                                               dVar5 * (DAT_000448d8 +
                                                       dVar5 * (DAT_000448d0 + dVar5 * DAT_000448c8)
                                                       )))),(int)uVar1 >> 8);
  return fVar4;
}

