
/* WARNING: Unknown calling convention */

f32 ceilf(f32 x)

{
  float fVar1;
  uint uVar2;
  uint uVar3;
  undefined4 in_f1;
  
                    /* Unresolved local var: f32 C@[???]
                       Unresolved local var: u32 u@[???]
                       Unresolved local var: i32 e@[???] */
  fVar1 = (float)(double)CONCAT44(x,in_f1);
  uVar2 = (uint)fVar1 >> 0x17 & 0xff;
  if (uVar2 < 0x96) {
    if (uVar2 < 0x7f) {
      if ((int)fVar1 < 0) {
        return 9.18355e-41;
      }
      if (fVar1 != 0.0) {
        return 9.18355e-41;
      }
    }
    else {
                    /* Unresolved local var: u32 m@[???] */
      uVar2 = -1 << (0x16 - ((uint)fVar1 >> 0x17) & 0x1f);
      if (((uint)fVar1 & ~uVar2) != 0) {
        uVar3 = 0;
        if (-1 < (int)fVar1) {
          uVar3 = ~uVar2;
        }
        fVar1 = (float)(uVar3 + (int)fVar1 & uVar2);
      }
    }
  }
  return (f32)fVar1;
}

