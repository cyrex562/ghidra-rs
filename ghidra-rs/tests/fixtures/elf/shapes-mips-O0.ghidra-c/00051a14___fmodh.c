
u16 __fmodh(u16 a,u16 b)

{
  f32 fVar1;
  ushort uVar2;
  uint uVar3;
  ushort uVar4;
  uint uVar5;
  uint uVar6;
  undefined2 in_register_00000012;
  undefined2 in_register_00000016;
  f32 fVar7;
  
                    /* Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u32 absResult@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u16 a@[???]
                       Unresolved local var: u16 aRep@[???]
                       Unresolved local var: u32 dstMinNormal@[???]
                       Unresolved local var: u32 result@[???] */
  uVar5 = a & 0x7fff;
  if ((uVar5 - 0x400 & 0xffff) < 0x7800) {
    uVar5 = uVar5 * 0x2000 + 0x38000000;
  }
  else if (uVar5 < 0x7c00) {
    if ((a & 0x7fff) == 0) {
      uVar5 = 0;
    }
    else {
                    /* Unresolved local var: u32 resultExponent@[???] */
      uVar5 = uVar5 << (LZCOUNT(uVar5 << 0x10) + 0x28U & 0x1f) ^ 0x800000 |
              (LZCOUNT(uVar5 << 0x10) + 0x1bU & 0x1f) * -0x800000 + 0x38800000;
    }
  }
  else {
    uVar5 = CONCAT22(in_register_00000012,a) << 0xd | 0x7f800000;
  }
                    /* Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u32 absResult@[???]
                       Unresolved local var: u32 dstMinNormal@[???]
                       Unresolved local var: u16 a@[???]
                       Unresolved local var: u16 aRep@[???]
                       Unresolved local var: u32 result@[???] */
  uVar6 = b & 0x7fff;
  if ((uVar6 - 0x400 & 0xffff) < 0x7800) {
    uVar6 = uVar6 * 0x2000 + 0x38000000;
  }
  else if (uVar6 < 0x7c00) {
    if ((b & 0x7fff) == 0) {
      uVar6 = 0;
    }
    else {
                    /* Unresolved local var: u32 resultExponent@[???] */
      uVar6 = uVar6 << (LZCOUNT(uVar6 << 0x10) + 0x28U & 0x1f) ^ 0x800000 |
              (LZCOUNT(uVar6 << 0x10) + 0x1bU & 0x1f) * -0x800000 + 0x38800000;
    }
  }
  else {
    uVar6 = CONCAT22(in_register_00000016,b) << 0xd | 0x7f800000;
  }
  fVar7 = fmod_f32((f32)(uVar5 | (a & 0x8000) << 0x10),(f32)(uVar6 | (b & 0x8000) << 0x10));
                    /* Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u32 aRep@[DW_OP_reg2(v0)]
                       Unresolved local var: u32 aAbs@[???]
                       Unresolved local var: u32 sign@[???]
                       Unresolved local var: u16 absResult@[???] */
  fVar1 = (f32)ABS((float)fVar7);
  if ((int)fVar1 + 0xc7800000U < (int)fVar1 + 0xb8800000U) {
                    /* Unresolved local var: u32 roundBits@[???] */
    uVar2 = (ushort)((uint)fVar1 >> 0xd);
    if (((uint)fVar7 & 0x1fff) < 0x1001) {
      uVar4 = uVar2 + 0x4000;
      if (((uint)fVar7 & 0x1fff) == 0x1000) {
        uVar4 = uVar4 + (uVar2 & 1);
      }
    }
    else {
      uVar4 = uVar2 + 0x4001;
    }
  }
  else if ((uint)fVar1 < 0x7f800001) {
    uVar5 = (uint)fVar1 >> 0x17;
    uVar4 = 0x7c00;
    if (uVar5 < 0x8f) {
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u32 shift@[???]
                       Unresolved local var: u32 significand@[???] */
      uVar4 = 0;
      if (0x71 - uVar5 < 0x18) {
        uVar6 = (uint)fVar7 & 0x7fffff | 0x800000;
                    /* Unresolved local var: u32 denormalizedSignificand@[???]
                       Unresolved local var: u32 sticky@[???]
                       Unresolved local var: u32 roundBits@[???] */
        uVar3 = uVar6 >> (0x71 - uVar5 & 0x1f);
        uVar5 = uVar3 & 0x1fff | (uint)(uVar6 << (uVar5 + 0xf & 0x1f) != 0);
        uVar4 = (ushort)(uVar3 >> 0xd);
        if (uVar5 < 0x1001) {
          if (uVar5 == 0x1000) {
            uVar4 = (uVar4 & 1) + uVar4;
          }
        }
        else {
          uVar4 = uVar4 + 1;
        }
      }
    }
  }
  else {
    uVar4 = (ushort)(((uint)fVar7 & 0x3fffff) >> 0xd) | 0x7e00;
  }
  return uVar4 | (ushort)((uint)fVar7 >> 0x10) & 0x8000;
}

