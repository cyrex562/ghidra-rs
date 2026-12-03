
/* WARNING: Unknown calling convention */

f32 floorf(f32 x)

{
  float fVar1;
  uint uVar2;
  uint uVar3;
  
                    /* Unresolved local var: f32 C@[???]
                       Unresolved local var: u32 u@[???]
                       Unresolved local var: i32 e@[???] */
  if ((uint)ABS((float)x) >> 0x17 < 0x96) {
    if ((uint)ABS((float)x) >> 0x17 < 0x7f) {
      fVar1 = (float)x;
      if ((uint)x < 0x80000000) {
        fVar1 = DAT_0004452c;
      }
      if (-1 < (int)x) {
        return (f32)fVar1;
      }
      x = (f32)-1.0;
      if (fVar1 == 0.0) {
        x = (f32)fVar1;
      }
    }
    else {
                    /* Unresolved local var: u32 m@[???] */
      uVar3 = 0x16 - ((uint)x >> 0x17) & 0x1f;
      uVar2 = ~(-1 << uVar3);
      if ((uVar2 & (uint)x) != 0) {
        if ((int)x < 0) {
          x = (f32)((int)x + uVar2);
        }
        return (f32)((uint)x & -1 << uVar3);
      }
    }
  }
  return x;
}

