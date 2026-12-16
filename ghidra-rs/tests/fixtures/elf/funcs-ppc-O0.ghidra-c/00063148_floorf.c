
/* WARNING: Unknown calling convention */

f32 floorf(f32 x)

{
  bool bVar1;
  float fVar2;
  uint uVar3;
  undefined4 in_f1;
  
                    /* Unresolved local var: f32 C@[???]
                       Unresolved local var: u32 u@[???]
                       Unresolved local var: i32 e@[???] */
  fVar2 = (float)(double)CONCAT44(x,in_f1);
  uVar3 = (uint)fVar2 >> 0x17 & 0xff;
  if (uVar3 < 0x96) {
    if (uVar3 < 0x7f) {
      bVar1 = -1 < (int)fVar2;
      fVar2 = 9.18355e-41;
      if (bVar1) {
        return 9.18355e-41;
      }
      if ((double)CONCAT44(x,in_f1) != 0.0) {
        return 9.18355e-41;
      }
    }
    else {
                    /* Unresolved local var: u32 m@[???] */
      uVar3 = -1 << (0x16 - ((uint)fVar2 >> 0x17) & 0x1f);
      if (((uint)fVar2 & ~uVar3) != 0) {
        fVar2 = (float)(((int)fVar2 >> 0x1f & ~uVar3) + (int)fVar2 & uVar3);
      }
    }
  }
  return (f32)fVar2;
}

