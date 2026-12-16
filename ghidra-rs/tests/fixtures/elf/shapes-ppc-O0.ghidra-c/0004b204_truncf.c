
/* WARNING: Unknown calling convention */

f32 truncf(f32 x)

{
  float fVar1;
  uint uVar2;
  uint uVar3;
  undefined4 in_f1;
  
                    /* Unresolved local var: u32 u@[???]
                       Unresolved local var: i32 e@[???]
                       Unresolved local var: u32 m@[???] */
  fVar1 = (float)(double)CONCAT44(x,in_f1);
  uVar2 = (uint)fVar1 >> 0x17 & 0xff;
  if (uVar2 < 0x96) {
    uVar3 = 1;
    if (0x7e < uVar2) {
      uVar3 = uVar2 - 0x76;
    }
    uVar2 = 0xffffffff >> (uVar3 & 0x3f);
    if ((uVar2 & (uint)fVar1) != 0) {
      fVar1 = (float)((uint)fVar1 & ~uVar2);
    }
  }
  return (f32)fVar1;
}

