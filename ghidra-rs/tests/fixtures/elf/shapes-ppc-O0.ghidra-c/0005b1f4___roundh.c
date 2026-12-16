
u16 __roundh(u16 x)

{
  uint uVar1;
  float fVar2;
  float fVar3;
  short sVar4;
  undefined6 in_register_00000018;
  float fVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ushort uVar8;
  longlong lVar9;
  uint uVar10;
  uint uVar11;
  
  uVar7 = CONCAT62(in_register_00000018,x);
                    /* Unresolved local var: u16 a@[???]
                       Unresolved local var: u16 aRep@[???]
                       Unresolved local var: u32 dstMinNormal@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u32 absResult@[???]
                       Unresolved local var: u16 sign@[???] */
  uVar10 = x & 0x7fff;
  if ((uVar10 - 0x400 & 0xffff) < 0x7800) {
    uVar6 = ((ulonglong)x & 0x7fff) * 0x2000 + 0x38000000;
  }
  else if (uVar10 < 0x7c00) {
    if ((x & 0x7fff) == 0) {
      uVar6 = 0;
    }
    else {
      lVar9 = LZCOUNT((uint)((uVar7 & 0xffffffff) << 0x10) & 0x7fff0000);
      uVar6 = (ulonglong)(uVar10 << ((int)lVar9 + 0x28U & 0x1f)) ^ 0x800000 |
              0x38800000 - ((lVar9 + 0x1b) * 0x800000 & 0xf800000U);
    }
  }
  else {
    uVar6 = (uVar7 & 0x7ffff) << 0xd | 0x7f800000;
  }
  fVar5 = (float)((uint)uVar6 | (uint)((uVar7 & 0xffffffff) << 0x10) & 0x80000000);
                    /* Unresolved local var: u32 e@[???]
                       Unresolved local var: f32 y@[???]
                       Unresolved local var: f32 x@[???]
                       Unresolved local var: f32 f32_toint@[???] */
  uVar7 = (uVar6 & 0xffffffff) >> 0x17 & 0xff;
  fVar2 = fVar5;
  if (uVar7 < 0x96) {
    fVar2 = ABS(fVar5);
    if (uVar7 < 0x7e) {
      fVar2 = fVar5 * 0.0;
    }
    else {
      fVar3 = (fVar2 + 8388608.0 + -8388608.0) - fVar2;
      if (fVar3 <= 0.5) {
        fVar2 = fVar2 + fVar3;
        if (fVar3 <= -0.5) {
          fVar2 = fVar2 + 1.0;
        }
      }
      else {
        fVar2 = fVar2 + fVar3 + -1.0;
      }
      if ((int)fVar5 < 0) {
        fVar2 = -fVar2;
      }
    }
  }
                    /* Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u32 aRep@[???]
                       Unresolved local var: u32 sign@[???]
                       Unresolved local var: u32 aAbs@[???]
                       Unresolved local var: u16 absResult@[???] */
  fVar5 = ABS(fVar2);
  if ((int)fVar5 + 0xc7800000U < (int)fVar5 + 0xb8800000U) {
                    /* Unresolved local var: u32 roundBits@[???] */
    sVar4 = (short)((uint)fVar2 >> 0xd);
    if (((uint)fVar2 & 0x1fff) < 0x1001) {
      uVar8 = sVar4 + 0x4000;
      if (((uint)fVar2 & 0x1fff) == 0x1000) {
        uVar8 = uVar8 + ((ushort)((uint)fVar2 >> 0xd) & 1);
      }
    }
    else {
      uVar8 = sVar4 + 0x4001;
    }
  }
  else if ((uint)fVar5 < 0x7f800001) {
    uVar10 = (uint)fVar2 >> 0x17 & 0xff;
    uVar8 = 0x7c00;
    if (uVar10 < 0x8f) {
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u32 shift@[???]
                       Unresolved local var: u32 significand@[???] */
      uVar8 = 0;
      if (0x71 - uVar10 < 0x18) {
                    /* Unresolved local var: u32 sticky@[???]
                       Unresolved local var: u32 roundBits@[???] */
        uVar11 = (uint)fVar2 & 0x7fffff | 0x800000;
        uVar1 = uVar11 >> (0x71 - uVar10 & 0x3f);
        uVar10 = uVar1 & 0x1fff | (uint)(uVar11 << (uVar10 + 0xf & 0x1f) != 0);
        uVar8 = (ushort)(uVar1 >> 0xd);
        if (uVar10 < 0x1001) {
          if (uVar10 == 0x1000) {
            uVar8 = ((ushort)(uVar1 >> 0xd) & 1) + uVar8;
          }
        }
        else {
          uVar8 = uVar8 + 1;
        }
      }
    }
  }
  else {
    uVar8 = (ushort)((uint)fVar2 >> 0xd) & 0x1ff | 0x7e00;
  }
  return uVar8 | (ushort)((uint)fVar2 >> 0x10) & 0x8000;
}

