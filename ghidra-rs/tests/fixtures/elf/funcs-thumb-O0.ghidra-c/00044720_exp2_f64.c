
/* WARNING: Unknown calling convention */

f64 exp2_f64(f64 x)

{
  int iVar1;
  uint uVar2;
  f64 fVar3;
  double dVar4;
  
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
    return NAN;
  }
  uVar2 = (uint)((ulonglong)x >> 0x20) & 0x7fffffff;
  if (uVar2 < 0x408ff000) {
    if (uVar2 < 0x3c900000) {
      return (f64)((double)x + 1.0);
    }
  }
  else {
    if ((-1 < (longlong)x) && (0x408fffff < uVar2)) {
      return (f64)((double)x * 8.98846567431158e+307);
    }
    if (0x7fefffff < uVar2) {
      return (f64)(-1.0 / (double)x);
    }
    if (((longlong)x < 0) && ((double)x <= -1075.0)) {
      return 0.0;
    }
  }
  uVar2 = SUB84((double)x + 26388279066624.0,0) + 0x80;
  iVar1 = (uVar2 & 0xff) * 0x10;
  dVar4 = ((double)x - ((double)x + 26388279066624.0 + -26388279066624.0)) -
          *(double *)(__anon_1006646218 + iVar1 + 8);
  fVar3 = ldexp__func_38((f64)(*(double *)(__anon_1006646218 + iVar1) +
                              *(double *)(__anon_1006646218 + iVar1) * dVar4 *
                              (dVar4 * (dVar4 * (dVar4 * (dVar4 * 0.0013333559164630223 +
                                                         0.009618129842126066) + 0.0555041086648214)
                                       + 0.2402265069591) + 0.6931471805599453)),(int)uVar2 >> 8);
  return fVar3;
}

