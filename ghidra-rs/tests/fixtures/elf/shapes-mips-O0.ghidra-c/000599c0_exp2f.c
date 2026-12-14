
f32 exp2f(f32 x)

{
  f32 fVar1;
  bool bVar2;
  uint uVar3;
  double dVar4;
  double dVar5;
  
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
  fVar1 = (f32)ABS((float)x);
  if ((uint)fVar1 < 0x42fc0001) {
    if ((uint)fVar1 < 0x33000001) {
      return (f32)((float)x + 1.0);
    }
  }
  else {
    if (0x7f800000 < (uint)fVar1) {
      return x;
    }
    if (0x42ffffff < (int)x) {
      return (f32)((float)x * 1.7014118e+38);
    }
    if (((int)x < 0) &&
       (((bVar2 = 0x618a < (uint)x >> 0x11, bVar2 || (((uint)x & 0xffff) != 0)) && (bVar2)))) {
      return 0.0;
    }
  }
  uVar3 = (int)((float)x + 786432.0) + 8;
  dVar4 = (double)((float)x - ((float)x + 786432.0 + -786432.0));
  dVar5 = *(double *)(__anon_973092331 + (uVar3 & 0xf) * 8) * dVar4;
  return (f32)(float)(((dVar4 * 0.009618354961276054 + 0.055505409836769104) * dVar4 * dVar4 * dVar5
                      + (dVar4 * 0.24022650718688965 + 0.6931471824645996) * dVar5 +
                        *(double *)(__anon_973092331 + (uVar3 & 0xf) * 8)) *
                     (double)((ulonglong)((uVar3 * 0x10000 & 0xfff00000) + 0x3ff00000) << 0x20));
}

