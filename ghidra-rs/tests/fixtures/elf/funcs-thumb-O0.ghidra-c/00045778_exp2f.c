
/* WARNING: Unknown calling convention */

f32 exp2f(f32 x)

{
  uint uVar1;
  f32 fVar2;
  double dVar3;
  double dVar4;
  
                    /* Unresolved local var: u32 tblsiz@[???]
                       Unresolved local var: f32 redux@[???]
                       Unresolved local var: f32 P1@[???]
                       Unresolved local var: f32 P2@[???]
                       Unresolved local var: f32 P3@[???]
                       Unresolved local var: f32 P4@[???]
                       Unresolved local var: u32 u@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: f32 uf@[???]
                       Unresolved local var: u32 i_0@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 t@[???]
                       Unresolved local var: f64 uk@[???] */
  fVar2 = (f32)ABS((float)x);
  if ((uint)fVar2 < 0x42fc0001) {
    if ((uint)fVar2 < 0x33000001) {
      return (f32)((float)x + 1.0);
    }
  }
  else {
    if (0x7f800000 < (uint)fVar2) {
      return x;
    }
    if (0x42ffffff < (int)x) {
      return (f32)((float)x * 1.7014118e+38);
    }
    if ((0x7fffffff < (uint)x) &&
       (((0xc315ffff < (uint)x || (((uint)x & 0xffff) != 0)) && (0xc315ffff < (uint)x)))) {
      return 0.0;
    }
  }
  dVar4 = (double)((float)x - ((float)x + 786432.0 + -786432.0));
  uVar1 = (int)((float)x + 786432.0) + 8;
  dVar3 = *(double *)(__anon_1006646287 + (uVar1 & 0xf) * 8) * dVar4;
  return (f32)(float)((*(double *)(__anon_1006646287 + (uVar1 & 0xf) * 8) +
                       (dVar4 * 0.24022650718688965 + 0.6931471824645996) * dVar3 +
                      (dVar4 * 0.009618354961276054 + 0.055505409836769104) * dVar4 * dVar4 * dVar3)
                     * (double)((ulonglong)(((uVar1 >> 4) + 0x3ff) * 0x100000) << 0x20));
}

