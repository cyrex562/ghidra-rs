
f32 ldexp__func_83(f32 x,i32 n)

{
  f32 fVar1;
  uint in_a0;
  int iVar2;
  uint uVar3;
  uint uVar4;
  float in_f0;
  
                    /* Unresolved local var: u32 mantissa_mask@[???]
                       Unresolved local var: u32 repr@[???]
                       Unresolved local var: u32 sign_bit@[???]
                       Unresolved local var: i32 exponent@[???] */
                    /* Unresolved local var: u32 remove_sign@[???] */
  if ((!NAN(in_f0)) && (((uint)in_f0 & 0x7f800000) >> 0x17 < 0xff)) {
    fVar1 = (f32)((uint)in_f0 & 0x80000000);
    uVar3 = (uint)ABS(in_f0) >> 0x17;
    if ((uint)ABS(in_f0) >> 0x17 == 0) {
      uVar3 = 8 - LZCOUNT((int)in_f0 << 1);
    }
    if ((int)in_a0 < 0) {
      if ((int)-uVar3 < (int)in_a0) {
        in_f0 = (float)(in_a0 * 0x800000 + (int)in_f0);
      }
      else {
                    /* Unresolved local var: u32 result@[???]
                       Unresolved local var: u5 shift@[???]
                       Unresolved local var: bool exact_tie@[???] */
        if ((int)in_a0 < (int)(-0x17 - uVar3)) {
          in_f0 = (float)fVar1;
        }
        else {
          uVar4 = 0x800000;
          iVar2 = 1 - (in_a0 + uVar3);
          if ((int)uVar3 < 1) {
            uVar4 = 0;
          }
          if ((int)-in_a0 < iVar2) {
            iVar2 = -in_a0;
          }
          in_f0 = (float)(((uVar4 | (uint)in_f0 & 0x7fffff) >> (iVar2 - 1U & 0x1f)) + 1 >> 1 &
                          ~(uint)(0x20U - LZCOUNT(~(uint)in_f0 & (int)in_f0 - 1U) ==
                                 (iVar2 - 1U & 0x1f)) | (uint)in_f0 & 0x80000000);
        }
      }
    }
    else if ((int)(0xfe - uVar3) < (int)in_a0) {
      in_f0 = (float)((uint)in_f0 & 0x80000000 | 0x7f800000);
    }
    else if ((int)(uVar3 + in_a0) < 1) {
      in_f0 = (float)((int)in_f0 << (in_a0 & 0x1f) | (uint)fVar1);
    }
    else if ((int)uVar3 < 1) {
                    /* Unresolved local var: u32 result@[???] */
      in_f0 = (float)((int)in_f0 << (1 - uVar3 & 0x1f) & 0x7fffffU | (uVar3 + in_a0) * 0x800000 |
                     (uint)fVar1);
    }
    else {
      in_f0 = (float)(in_a0 * 0x800000 + (int)in_f0);
    }
  }
  return (f32)in_f0;
}

