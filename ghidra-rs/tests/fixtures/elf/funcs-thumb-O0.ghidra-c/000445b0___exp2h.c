
/* WARNING: Unknown calling convention */

f16 __exp2h(f16 x)

{
  u16 uVar1;
  float a;
  uint uVar2;
  float fVar3;
  double dVar4;
  double dVar5;
  
  a = (float)__aeabi_h2f((u16)x);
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
  fVar3 = ABS(a);
  if ((uint)fVar3 < 0x42fc0001) {
    if ((uint)fVar3 < 0x33000001) {
      a = a + 1.0;
      goto LAB_000446d4;
    }
  }
  else {
    if (0x7f800000 < (uint)fVar3) goto LAB_000446d4;
    if (0x42ffffff < (int)a) {
      a = a * 1.7014118e+38;
      goto LAB_000446d4;
    }
    if ((0x7fffffff < (uint)a) &&
       (((0xc315ffff < (uint)a || (((uint)a & 0xffff) != 0)) && (0xc315ffff < (uint)a)))) {
      a = 0.0;
      goto LAB_000446d4;
    }
  }
  dVar5 = (double)(a - (a + 786432.0 + -786432.0));
  uVar2 = (int)(a + 786432.0) + 8;
  dVar4 = *(double *)(__anon_1006646287 + (uVar2 & 0xf) * 8) * dVar5;
  a = (float)((*(double *)(__anon_1006646287 + (uVar2 & 0xf) * 8) +
               (dVar5 * 0.24022650718688965 + 0.6931471824645996) * dVar4 +
              (dVar5 * 0.009618354961276054 + 0.055505409836769104) * dVar5 * dVar5 * dVar4) *
             (double)((ulonglong)(((uVar2 >> 4) + 0x3ff) * 0x100000) << 0x20));
LAB_000446d4:
  uVar1 = __aeabi_f2h((u32)a);
  return (f16)(float)(uint)uVar1;
}

