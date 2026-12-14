
f64 exp2_f64(f64 x)

{
  uint uVar1;
  double in_f0_1;
  f64 fVar2;
  
                    /* Unresolved local var: u32 tblsiz@[???]
                       Unresolved local var: f64 redux@[???]
                       Unresolved local var: f64 P1@[???]
                       Unresolved local var: f64 P2@[???]
                       Unresolved local var: f64 P3@[???]
                       Unresolved local var: f64 P4@[???]
                       Unresolved local var: f64 P5@[???]
                       Unresolved local var: u64 ux@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: f64 uf@[???]
                       Unresolved local var: u32 i_0@[???]
                       Unresolved local var: u32 k@[???]
                       Unresolved local var: i32 ik@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 t@[???]
                       Unresolved local var: f64 r@[???] */
  if (NAN(in_f0_1)) {
    return NAN;
  }
  uVar1 = (uint)((ulonglong)in_f0_1 >> 0x20) & 0x7fffffff;
  if (uVar1 < 0x408ff000) {
    if (uVar1 >> 0x14 < 0x3c9) {
      return (f64)(in_f0_1 + 1.0);
    }
  }
  else {
    if ((-1 < (longlong)in_f0_1) && (0x408 < uVar1 >> 0x14)) {
      return (f64)(in_f0_1 * 8.98846567431158e+307);
    }
    if (0x7fe < uVar1 >> 0x14) {
      return (f64)(-1.0 / in_f0_1);
    }
    if (((longlong)in_f0_1 < 0) && (in_f0_1 <= -1075.0)) {
      return 0.0;
    }
  }
  fVar2 = ldexp__func_29(*(f64 *)(__anon_973092261 +
                                 ((SUB84(in_f0_1 + 26388279066624.0,0) + 0x80) * 0x10 & 0xff0U) + 8)
                         ,(i32)&__DT_MIPS_BASE_ADDRESS);
  return fVar2;
}

