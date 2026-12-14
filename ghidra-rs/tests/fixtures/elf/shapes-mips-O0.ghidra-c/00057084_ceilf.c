
/* WARNING: Unknown calling convention */

f32 ceilf(f32 x)

{
  uint uVar1;
  uint uVar2;
  f32 fVar3;
  
                    /* Unresolved local var: f32 C@[???]
                       Unresolved local var: u32 u@[???]
                       Unresolved local var: i32 e@[???] */
  fVar3 = x;
  if ((uint)ABS((float)x) >> 0x17 < 0x96) {
    if ((uint)ABS((float)x) >> 0x17 < 0x7f) {
      if ((int)x < 0) {
        fVar3 = -0.0;
      }
      else {
        fVar3 = 1.0;
        if (x == 0.0) {
          fVar3 = x;
        }
      }
    }
    else {
                    /* Unresolved local var: u32 m@[???] */
      uVar1 = -1 << (0x16 - ((uint)x >> 0x17) & 0x1f);
      uVar2 = ~uVar1;
      if ((uVar2 & (uint)x) != 0) {
        if ((int)x < 0) {
          uVar2 = 0;
        }
        fVar3 = (f32)(uVar2 + (int)x & uVar1);
      }
    }
  }
  return fVar3;
}

