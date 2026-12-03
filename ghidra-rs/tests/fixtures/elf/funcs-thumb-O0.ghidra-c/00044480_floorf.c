
/* WARNING: Unknown calling convention */

f32 floorf(f32 x)

{
  uint uVar1;
  uint uVar2;
  float fVar3;
  
                    /* Unresolved local var: f32 C@[???]
                       Unresolved local var: u32 u@[???]
                       Unresolved local var: i32 e@[???] */
  if ((uint)ABS((float)x) >> 0x17 < 0x96) {
    if ((uint)ABS((float)x) >> 0x17 < 0x7f) {
      fVar3 = (float)x;
      if ((uint)x < 0x80000000) {
        fVar3 = 0.0;
      }
      if (-1 < (int)x) {
        return (f32)fVar3;
      }
      x = (f32)-1.0;
      if (fVar3 == 0.0) {
        x = (f32)fVar3;
      }
    }
    else {
                    /* Unresolved local var: u32 m@[???] */
      uVar2 = 0x16 - ((uint)x >> 0x17) & 0x1f;
      uVar1 = ~(-1 << uVar2);
      if ((uVar1 & (uint)x) != 0) {
        if ((int)x < 0) {
          x = (f32)((int)x + uVar1);
        }
        return (f32)((uint)x & -1 << uVar2);
      }
    }
  }
  return x;
}

