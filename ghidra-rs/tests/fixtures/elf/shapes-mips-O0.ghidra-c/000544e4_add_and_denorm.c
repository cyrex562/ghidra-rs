
f64 add_and_denorm(f64 a,f64 b,i32 scale)

{
  int in_a0;
  uint in_a2;
  double in_f0_1;
  double dVar1;
  f64 fVar2;
  double in_f2_3;
  double dVar3;
  
                    /* Unresolved local var: compiler_rt.fma.dd sum@[???] */
                    /* Unresolved local var: compiler_rt.fma.dd ret@[???]
                       Unresolved local var: f64 s@[???] */
  dVar1 = in_f0_1 + in_f2_3;
  dVar3 = (in_f2_3 - (dVar1 - in_f0_1)) + (in_f0_1 - (dVar1 - (dVar1 - in_f0_1)));
  if (dVar3 != 0.0) {
                    /* Unresolved local var: u64 uhii@[???]
                       Unresolved local var: i32 bits_lost@[???] */
    in_a2 = (uint)(((ulonglong)dVar1 & 1) == 0);
    if (in_a2 != ((uint)(((ulonglong)dVar1 & 0x7fffffff00000001) >> 0x34) != -in_a0)) {
                    /* Unresolved local var: u64 uloi@[???] */
      in_a2 = (uint)(SUB84(dVar1,0) <
                    (((uint)((ulonglong)dVar3 >> 0x20) ^ (uint)((ulonglong)dVar1 >> 0x20)) >> 0x1e &
                    2));
    }
  }
  fVar2 = ldexp__func_29(a,in_a2);
  return fVar2;
}

