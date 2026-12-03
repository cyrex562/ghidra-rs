
f64 add_and_denorm(f64 a,f64 b,i32 scale)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  f64 fVar5;
  double dVar6;
  
                    /* Unresolved local var: compiler_rt.fma.dd sum@[???] */
                    /* Unresolved local var: compiler_rt.fma.dd ret@[???]
                       Unresolved local var: f64 s@[???] */
  fVar5 = (f64)((double)a + (double)b);
  dVar6 = ((double)b - ((double)fVar5 - (double)a)) +
          ((double)a - ((double)fVar5 - ((double)fVar5 - (double)a)));
  if (dVar6 != 0.0) {
                    /* Unresolved local var: u64 uhii@[???]
                       Unresolved local var: i32 bits_lost@[???] */
    uVar1 = (uint)((ulonglong)fVar5 >> 0x20);
    uVar4 = SUB84(fVar5,0);
    if ((~uVar4 & 1) != (uint)(((uVar1 & 0x7fffffff) >> 0x14) + scale != 0)) {
                    /* Unresolved local var: u64 uloi@[???] */
      uVar2 = ((uint)((ulonglong)dVar6 >> 0x20) ^ uVar1) >> 0x1e & 2;
      uVar3 = uVar4 - uVar2;
      fVar5 = (f64)CONCAT44((uVar1 - (uVar4 < uVar2)) + (uint)(0xfffffffe < uVar3),uVar3 + 1);
    }
  }
  fVar5 = ldexp__func_38(fVar5,scale);
  return fVar5;
}

