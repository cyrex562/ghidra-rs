
u16 __roundh(u16 x)

{
  ushort uVar1;
  uint uVar2;
  uint uVar3;
  ushort uVar4;
  uint uVar5;
  float fVar6;
  undefined2 in_register_00000012;
  float fVar7;
  float fVar8;
  
                    /* Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u32 absResult@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u16 a@[???]
                       Unresolved local var: u16 aRep@[???]
                       Unresolved local var: u32 dstMinNormal@[???] */
  uVar5 = x & 0x7fff;
  if ((uVar5 - 0x400 & 0xffff) < 0x7800) {
    fVar7 = (float)(uVar5 * 0x2000 + 0x38000000);
  }
  else if (uVar5 < 0x7c00) {
    if ((x & 0x7fff) == 0) {
      fVar7 = 0.0;
    }
    else {
                    /* Unresolved local var: u32 resultExponent@[???] */
      fVar7 = (float)(uVar5 << (LZCOUNT(uVar5 << 0x10) + 0x28U & 0x1f) ^ 0x800000 |
                     (LZCOUNT(uVar5 << 0x10) + 0x1bU & 0x1f) * -0x800000 + 0x38800000);
    }
  }
  else {
    fVar7 = (float)(CONCAT22(in_register_00000012,x) << 0xd | 0x7f800000);
  }
                    /* Unresolved local var: u32 e@[???]
                       Unresolved local var: f32 y@[???]
                       Unresolved local var: f32 x@[???]
                       Unresolved local var: f32 f32_toint@[???] */
  fVar6 = (float)((uint)fVar7 | (x & 0x8000) << 0x10);
  fVar8 = fVar6;
  if ((uint)ABS(fVar7) >> 0x17 < 0x96) {
    fVar8 = ABS(fVar7);
    if ((uint)ABS(fVar7) >> 0x17 < 0x7e) {
      fVar8 = fVar6 * 0.0;
    }
    else {
      fVar7 = (fVar8 + 8388608.0 + -8388608.0) - fVar8;
      if (0.5 < fVar7) {
        fVar8 = fVar8 + fVar7 + -1.0;
      }
      else {
        fVar8 = fVar8 + fVar7;
        if (fVar7 <= -0.5) {
          fVar8 = fVar8 + 1.0;
        }
      }
      if ((int)fVar6 < 0) {
        fVar8 = -fVar8;
      }
    }
  }
                    /* Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u32 aRep@[???]
                       Unresolved local var: u32 sign@[???]
                       Unresolved local var: u16 absResult@[???]
                       Unresolved local var: u32 aAbs@[???] */
  fVar7 = ABS(fVar8);
  if ((int)fVar7 + 0xc7800000U < (int)fVar7 + 0xb8800000U) {
                    /* Unresolved local var: u32 roundBits@[???] */
    uVar1 = (ushort)((uint)fVar7 >> 0xd);
    if (((uint)fVar8 & 0x1fff) < 0x1001) {
      uVar4 = uVar1 + 0x4000;
      if (((uint)fVar8 & 0x1fff) == 0x1000) {
        uVar4 = uVar4 + (uVar1 & 1);
      }
    }
    else {
      uVar4 = uVar1 + 0x4001;
    }
  }
  else if ((uint)fVar7 < 0x7f800001) {
    uVar5 = (uint)fVar7 >> 0x17;
    uVar4 = 0x7c00;
    if (uVar5 < 0x8f) {
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u32 shift@[???]
                       Unresolved local var: u32 significand@[???] */
      uVar4 = 0;
      if (0x71 - uVar5 < 0x18) {
        uVar2 = (uint)fVar8 & 0x7fffff | 0x800000;
                    /* Unresolved local var: u32 denormalizedSignificand@[???]
                       Unresolved local var: u32 sticky@[???]
                       Unresolved local var: u32 roundBits@[???] */
        uVar3 = uVar2 >> (0x71 - uVar5 & 0x1f);
        uVar5 = uVar3 & 0x1fff | (uint)(uVar2 << (uVar5 + 0xf & 0x1f) != 0);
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
    uVar4 = (ushort)(((uint)fVar8 & 0x3fffff) >> 0xd) | 0x7e00;
  }
  return uVar4 | (ushort)((uint)fVar8 >> 0x10) & 0x8000;
}

