
/* WARNING: Unknown calling convention */

f32 exp2f(f32 x)

{
  bool bVar1;
  float fVar2;
  float fVar3;
  undefined4 in_f1;
  
  fVar2 = (float)(double)CONCAT44(x,in_f1);
                    /* Unresolved local var: u32 tblsiz@[???]
                       Unresolved local var: f32 redux@[???]
                       Unresolved local var: f32 P1@[???]
                       Unresolved local var: f32 P2@[???]
                       Unresolved local var: f32 P3@[???]
                       Unresolved local var: f32 P4@[???]
                       Unresolved local var: u32 u@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: u32 i_0@[???]
                       Unresolved local var: f32 uf@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 t@[???]
                       Unresolved local var: f64 uk@[???] */
  fVar3 = ABS(fVar2);
  if ((uint)fVar3 < 0x42fc0001) {
    if ((uint)fVar3 < 0x33000001) {
      return 9.18355e-41;
    }
    return 9.18355e-41;
  }
  if ((uint)fVar3 < 0x7f800001) {
    if ((int)fVar2 < 0x43000000) {
      if (-1 < (int)fVar2) {
        return 9.18355e-41;
      }
      bVar1 = (uint)fVar2 >> 0x11 < 0x618b;
      if ((bVar1) && (((uint)fVar2 & 0xffff) == 0)) {
        return 9.18355e-41;
      }
      if (bVar1) {
        return 9.18355e-41;
      }
      return 9.18355e-41;
    }
    fVar2 = 9.18355e-41;
  }
  return (f32)fVar2;
}

