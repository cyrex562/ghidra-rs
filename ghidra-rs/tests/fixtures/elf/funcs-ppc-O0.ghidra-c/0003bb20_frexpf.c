
f32 frexpf(f32 x,c_int *e)

{
  float fVar1;
  int iVar2;
  uint uVar3;
  double in_f1;
  
                    /* Unresolved local var: math.frexp.Frexp(f32) r@[???] */
  if (NAN(in_f1)) {
    *(undefined4 *)x = 0;
    return x;
  }
                    /* Unresolved local var: math.frexp.Frexp(f32) result@[???]
                       Unresolved local var: u32 v@[???]
                       Unresolved local var: u23 m@[???]
                       Unresolved local var: u8 e@[???] */
  fVar1 = (float)in_f1;
  iVar2 = 0;
  uVar3 = (uint)fVar1 >> 0x17 & 0xff;
  if (uVar3 != 0xff) {
    if (uVar3 == 0) {
      if (((uint)fVar1 & 0x7fffff) != 0) {
                    /* Unresolved local var: u5 offset@[???]
                       Unresolved local var: u5 shift@[???] */
        iVar2 = -0x7e - (int)LZCOUNT((int)fVar1 << 9);
                    /* Unresolved local var: bool is_shl@[???] */
      }
    }
    else {
      iVar2 = ((uint)fVar1 >> 0x17 & 0xff) - 0x7e;
    }
  }
  *(int *)x = iVar2;
  return x;
}

