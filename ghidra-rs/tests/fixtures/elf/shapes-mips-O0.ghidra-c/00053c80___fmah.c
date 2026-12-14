
u16 __fmah(u16 x,u16 y,u16 z)

{
  float fVar1;
  float fVar2;
  ushort uVar3;
  uint uVar4;
  uint uVar5;
  ushort uVar6;
  uint uVar7;
  undefined2 in_register_00000012;
  undefined2 in_register_00000016;
  undefined2 in_register_0000001a;
  
                    /* Unresolved local var: u16 a@[DW_OP_reg4(a0)]
                       Unresolved local var: u16 aRep@[DW_OP_reg4(a0)]
                       Unresolved local var: u32 dstMinNormal@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u32 absResult@[???]
                       Unresolved local var: u16 sign@[???] */
  uVar4 = x & 0x7fff;
  if ((uVar4 - 0x400 & 0xffff) < 0x7800) {
    uVar4 = uVar4 * 0x2000 + 0x38000000;
  }
  else if (uVar4 < 0x7c00) {
    if ((x & 0x7fff) == 0) {
      uVar4 = 0;
    }
    else {
                    /* Unresolved local var: u32 resultExponent@[???] */
      uVar4 = uVar4 << (LZCOUNT(uVar4 << 0x10) + 0x28U & 0x1f) ^ 0x800000 |
              (LZCOUNT(uVar4 << 0x10) + 0x1bU & 0x1f) * -0x800000 + 0x38800000;
    }
  }
  else {
    uVar4 = CONCAT22(in_register_00000012,x) << 0xd | 0x7f800000;
  }
                    /* Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u32 absResult@[???]
                       Unresolved local var: u32 dstMinNormal@[???]
                       Unresolved local var: u16 a@[???]
                       Unresolved local var: u16 aRep@[???]
                       Unresolved local var: u32 result@[???] */
  uVar7 = y & 0x7fff;
  if ((uVar7 - 0x400 & 0xffff) < 0x7800) {
    uVar7 = uVar7 * 0x2000 + 0x38000000;
  }
  else if (uVar7 < 0x7c00) {
    if ((y & 0x7fff) == 0) {
      uVar7 = 0;
    }
    else {
                    /* Unresolved local var: u32 resultExponent@[???] */
      uVar7 = uVar7 << (LZCOUNT(uVar7 << 0x10) + 0x28U & 0x1f) ^ 0x800000 |
              (LZCOUNT(uVar7 << 0x10) + 0x1bU & 0x1f) * -0x800000 + 0x38800000;
    }
  }
  else {
    uVar7 = CONCAT22(in_register_00000016,y) << 0xd | 0x7f800000;
  }
                    /* Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u32 absResult@[???]
                       Unresolved local var: u32 dstMinNormal@[???]
                       Unresolved local var: u16 a@[???]
                       Unresolved local var: u16 aRep@[???]
                       Unresolved local var: u32 result@[???] */
  uVar5 = z & 0x7fff;
  if ((uVar5 - 0x400 & 0xffff) < 0x7800) {
    uVar5 = uVar5 * 0x2000 + 0x38000000;
  }
  else if (uVar5 < 0x7c00) {
    if ((z & 0x7fff) == 0) {
      uVar5 = 0;
    }
    else {
                    /* Unresolved local var: u32 resultExponent@[???] */
      uVar5 = uVar5 << (LZCOUNT(uVar5 << 0x10) + 0x28U & 0x1f) ^ 0x800000 |
              (LZCOUNT(uVar5 << 0x10) + 0x1bU & 0x1f) * -0x800000 + 0x38800000;
    }
  }
  else {
    uVar5 = CONCAT22(in_register_0000001a,z) << 0xd | 0x7f800000;
  }
                    /* Unresolved local var: f64 xy_z@[???]
                       Unresolved local var: u64 u@[???]
                       Unresolved local var: u64 e@[???] */
  fVar2 = (float)(uVar4 | (x & 0x8000) << 0x10) * (float)(uVar7 | (y & 0x8000) << 0x10) +
          (float)(uVar5 | (z & 0x8000) << 0x10);
                    /* Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u32 aRep@[DW_OP_reg2(v0)]
                       Unresolved local var: u32 aAbs@[???]
                       Unresolved local var: u32 sign@[???]
                       Unresolved local var: u16 absResult@[???] */
  fVar1 = ABS(fVar2);
  if ((int)fVar1 + 0xc7800000U < (int)fVar1 + 0xb8800000U) {
                    /* Unresolved local var: u32 roundBits@[???] */
    uVar3 = (ushort)((uint)fVar1 >> 0xd);
    if (((uint)fVar2 & 0x1fff) < 0x1001) {
      uVar6 = uVar3 + 0x4000;
      if (((uint)fVar2 & 0x1fff) == 0x1000) {
        uVar6 = uVar6 + (uVar3 & 1);
      }
    }
    else {
      uVar6 = uVar3 + 0x4001;
    }
  }
  else if ((uint)fVar1 < 0x7f800001) {
    uVar4 = (uint)fVar1 >> 0x17;
    uVar6 = 0x7c00;
    if (uVar4 < 0x8f) {
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u32 shift@[???]
                       Unresolved local var: u32 significand@[???] */
      uVar6 = 0;
      if (0x71 - uVar4 < 0x18) {
        uVar7 = (uint)fVar2 & 0x7fffff | 0x800000;
                    /* Unresolved local var: u32 denormalizedSignificand@[???]
                       Unresolved local var: u32 sticky@[???]
                       Unresolved local var: u32 roundBits@[???] */
        uVar5 = uVar7 >> (0x71 - uVar4 & 0x1f);
        uVar4 = uVar5 & 0x1fff | (uint)(uVar7 << (uVar4 + 0xf & 0x1f) != 0);
        uVar6 = (ushort)(uVar5 >> 0xd);
        if (uVar4 < 0x1001) {
          if (uVar4 == 0x1000) {
            uVar6 = (uVar6 & 1) + uVar6;
          }
        }
        else {
          uVar6 = uVar6 + 1;
        }
      }
    }
  }
  else {
    uVar6 = (ushort)(((uint)fVar2 & 0x3fffff) >> 0xd) | 0x7e00;
  }
  return uVar6 | (ushort)((uint)fVar2 >> 0x10) & 0x8000;
}

