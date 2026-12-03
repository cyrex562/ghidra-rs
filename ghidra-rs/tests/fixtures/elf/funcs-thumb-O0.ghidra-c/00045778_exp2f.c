
/* WARNING: Unknown calling convention */

f32 exp2f(f32 x)

{
  uint uVar1;
  f32 fVar2;
  double dVar3;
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
      return (f32)((float)x * DAT_000458d0);
    }
    if ((0x7fffffff < (uint)x) &&
       (((0xc315ffff < (uint)x || (((uint)x & 0xffff) != 0)) && (0xc315ffff < (uint)x)))) {
      return DAT_000458c4;
    }
  }
  dVar4 = (double)((float)x - ((float)x + DAT_000458c8 + DAT_000458cc));
  uVar1 = (int)((float)x + DAT_000458c8) + 8;
  dVar5 = *(double *)(DAT_000458d4 + 0x45840 + (uVar1 & 0xf) * 8);
  dVar3 = dVar5 * dVar4;
  return (f32)(float)((dVar5 + (DAT_000458a8 + dVar4 * DAT_000458a0) * dVar3 +
                      (DAT_000458b8 + dVar4 * DAT_000458b0) * dVar4 * dVar4 * dVar3) *
                     (double)((ulonglong)(((uVar1 >> 4) + 0x3ff) * 0x100000) << 0x20));
}

