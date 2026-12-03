
/* WARNING: Unknown calling convention */

void __extendsfxf2(f32 a)

{
  undefined4 *in_r0;
  ushort uVar1;
  f32 fVar2;
  uint uVar3;
  uint uVar4;
  
                    /* Unresolved local var: math.F80 dst@[???]
                       Unresolved local var: u32 a_abs@[???] */
  fVar2 = (f32)ABS((float)a);
  if ((int)fVar2 - 0x800000U >> 0x18 < 0x7f) {
    uVar3 = (int)a << 8 | 0x80000000;
    uVar1 = (ushort)((uint)fVar2 >> 0x17) + 0x3f80;
  }
  else if ((uint)fVar2 < 0x7f800000) {
    if (fVar2 == 0.0) {
      uVar3 = 0;
      uVar1 = 0;
    }
    else {
                    /* Unresolved local var: u16 scale@[???] */
      uVar4 = LZCOUNT(fVar2) + 0x38U & 0x3f;
      uVar3 = (int)fVar2 << uVar4 + 8 | 0x80000000;
      uVar1 = (ushort)((uint)fVar2 >> (0x17 - uVar4 & 0xff)) ^ 1 | 0x3f81U - (short)uVar4;
    }
  }
  else {
    uVar3 = ((uint)a & 0x7fffff) << 8 | 0x80000000;
    uVar1 = 0x7fff;
  }
  *in_r0 = 0;
  in_r0[1] = uVar3;
  if (0x7fffffff < (uint)a) {
    uVar1 = uVar1 | 0x8000;
  }
  *(ushort *)(in_r0 + 2) = uVar1;
  return;
}

