
f32 ldexp__func_144(f32 x,i32 n)

{
  float fVar1;
  undefined4 in_register_00000018;
  ulonglong uVar2;
  f32 fVar3;
  ulonglong uVar4;
  int iVar5;
  double in_f1;
  
                    /* Unresolved local var: u32 mantissa_mask@[???]
                       Unresolved local var: u32 repr@[???]
                       Unresolved local var: u32 sign_bit@[???]
                       Unresolved local var: i32 exponent@[???] */
  uVar2 = CONCAT44(in_register_00000018,x);
  fVar1 = (float)in_f1;
  if ((!NAN(in_f1)) && (((uint)(float)in_f1 >> 0x17 & 0xff) < 0xff)) {
    uVar4 = (ulonglong)((uint)fVar1 >> 0x17) & 0xff;
    if (((uint)fVar1 >> 0x17 & 0xff) == 0) {
      uVar4 = 8 - LZCOUNT((int)fVar1 << 1);
    }
    iVar5 = (int)uVar4;
    if ((int)x < 0) {
      if (-iVar5 < (int)x) {
        return (f32)((int)x * 0x800000 + (int)fVar1);
      }
                    /* Unresolved local var: u5 shift@[???]
                       Unresolved local var: u32 result@[???]
                       Unresolved local var: bool exact_tie@[???] */
      if ((int)x < -0x17 - iVar5) {
        return x;
      }
      fVar3 = (f32)((uint)(float)in_f1 & 0x80000000);
      if (((uint)(float)in_f1 & 0x80000000) == 0) {
        return fVar3;
      }
      return fVar3;
    }
    if ((int)x <= 0xfe - iVar5) {
      if ((longlong)(uVar4 + uVar2) < 1) {
        return (f32)((int)fVar1 << ((uint)x & 0x3f) | (uint)fVar1 & 0x80000000);
      }
      if (iVar5 < 1) {
                    /* Unresolved local var: u32 result@[???] */
        return (f32)((uint)((uVar4 + uVar2 & 0xffffffff) << 0x17) |
                     (int)fVar1 << (1U - iVar5 & 0x3f) & 0x7fffffU | (uint)fVar1 & 0x80000000);
      }
      return (f32)((int)x * 0x800000 + (int)fVar1);
    }
    if (((uint)(float)in_f1 & 0x80000000) != 0) {
      return 9.27323e-41;
    }
    uVar2 = ZEXT48(&DAT_00010394);
  }
  return (f32)uVar2;
}

