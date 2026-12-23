
u16 __fmah(u16 x,u16 y,u16 z)

{
  float fVar1;
  int iVar2;
  short sVar3;
  undefined6 in_register_00000018;
  ulonglong uVar4;
  uint uVar5;
  uint uVar6;
  undefined6 in_register_00000020;
  ulonglong uVar7;
  float fVar8;
  ushort uVar9;
  undefined6 in_register_00000028;
  ulonglong uVar10;
  uint uVar11;
  
  uVar10 = CONCAT62(in_register_00000028,z);
  uVar7 = CONCAT62(in_register_00000020,y);
  uVar4 = CONCAT62(in_register_00000018,x);
                    /* Unresolved local var: u16 a@[???]
                       Unresolved local var: u16 aRep@[???]
                       Unresolved local var: u32 dstMinNormal@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u32 absResult@[???]
                       Unresolved local var: u32 result@[???] */
  uVar11 = x & 0x7fff;
  if ((uVar11 - 0x400 & 0xffff) < 0x7800) {
    uVar11 = ((uint)((uVar4 & 0xffffffff) << 0xd) & 0xfffe000) + 0x38000000;
  }
  else if (uVar11 < 0x7c00) {
    if ((x & 0x7fff) == 0) {
      uVar11 = 0;
    }
    else {
      iVar2 = (int)LZCOUNT((uint)((uVar4 & 0xffffffff) << 0x10) & 0x7fff0000);
      uVar11 = uVar11 << (iVar2 + 0x28U & 0x1f) ^ 0x800000 |
               0x38800000 - ((iVar2 + 0x1b) * 0x800000 & 0xf800000U);
    }
  }
  else {
    uVar11 = (uint)((uVar4 & 0xffffffff) << 0xd) | 0x7f800000;
  }
                    /* Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u32 absResult@[???]
                       Unresolved local var: u32 dstMinNormal@[???]
                       Unresolved local var: u16 a@[???]
                       Unresolved local var: u16 aRep@[???]
                       Unresolved local var: u32 result@[???] */
  uVar5 = y & 0x7fff;
  if ((uVar5 - 0x400 & 0xffff) < 0x7800) {
    uVar5 = ((uint)((uVar7 & 0xffffffff) << 0xd) & 0xfffe000) + 0x38000000;
  }
  else if (uVar5 < 0x7c00) {
    if ((y & 0x7fff) == 0) {
      uVar5 = 0;
    }
    else {
      iVar2 = (int)LZCOUNT((uint)((uVar7 & 0xffffffff) << 0x10) & 0x7fff0000);
      uVar5 = uVar5 << (iVar2 + 0x28U & 0x1f) ^ 0x800000 |
              0x38800000 - ((iVar2 + 0x1b) * 0x800000 & 0xf800000U);
    }
  }
  else {
    uVar5 = (uint)((uVar7 & 0xffffffff) << 0xd) | 0x7f800000;
  }
                    /* Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u32 absResult@[???]
                       Unresolved local var: u32 dstMinNormal@[???]
                       Unresolved local var: u16 a@[???]
                       Unresolved local var: u16 aRep@[???]
                       Unresolved local var: u32 result@[???] */
  uVar6 = z & 0x7fff;
  if ((uVar6 - 0x400 & 0xffff) < 0x7800) {
    uVar6 = ((uint)((uVar10 & 0xffffffff) << 0xd) & 0xfffe000) + 0x38000000;
  }
  else if (uVar6 < 0x7c00) {
    if ((z & 0x7fff) == 0) {
      uVar6 = 0;
    }
    else {
      iVar2 = (int)LZCOUNT((uint)((uVar10 & 0xffffffff) << 0x10) & 0x7fff0000);
      uVar6 = uVar6 << (iVar2 + 0x28U & 0x1f) ^ 0x800000 |
              0x38800000 - ((iVar2 + 0x1b) * 0x800000 & 0xf800000U);
    }
  }
  else {
    uVar6 = (uint)((uVar10 & 0xffffffff) << 0xd) | 0x7f800000;
  }
                    /* Unresolved local var: f64 xy@[???]
                       Unresolved local var: f64 xy_z@[???]
                       Unresolved local var: u64 u@[???]
                       Unresolved local var: u64 e@[???] */
  fVar1 = (float)(uVar11 | (uint)((uVar4 & 0xffffffff) << 0x10) & 0x80000000) *
          (float)(uVar5 | (uint)((uVar7 & 0xffffffff) << 0x10) & 0x80000000) +
          (float)(uVar6 | (uint)((uVar10 & 0xffffffff) << 0x10) & 0x80000000);
                    /* Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u32 aRep@[???]
                       Unresolved local var: u32 sign@[???]
                       Unresolved local var: u32 aAbs@[???]
                       Unresolved local var: u16 absResult@[???] */
  fVar8 = ABS(fVar1);
  if ((int)fVar8 + 0xc7800000U < (int)fVar8 + 0xb8800000U) {
                    /* Unresolved local var: u32 roundBits@[???] */
    sVar3 = (short)((uint)fVar1 >> 0xd);
    if (((uint)fVar1 & 0x1fff) < 0x1001) {
      uVar9 = sVar3 + 0x4000;
      if (((uint)fVar1 & 0x1fff) == 0x1000) {
        uVar9 = uVar9 + ((ushort)((uint)fVar1 >> 0xd) & 1);
      }
    }
    else {
      uVar9 = sVar3 + 0x4001;
    }
  }
  else if ((uint)fVar8 < 0x7f800001) {
    uVar11 = (uint)fVar1 >> 0x17 & 0xff;
    uVar9 = 0x7c00;
    if (uVar11 < 0x8f) {
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u32 shift@[???]
                       Unresolved local var: u32 significand@[???] */
      uVar9 = 0;
      if (0x71 - uVar11 < 0x18) {
                    /* Unresolved local var: u32 sticky@[???]
                       Unresolved local var: u32 roundBits@[???] */
        uVar6 = (uint)fVar1 & 0x7fffff | 0x800000;
        uVar5 = uVar6 >> (0x71 - uVar11 & 0x3f);
        uVar11 = uVar5 & 0x1fff | (uint)(uVar6 << (uVar11 + 0xf & 0x1f) != 0);
        uVar9 = (ushort)(uVar5 >> 0xd);
        if (uVar11 < 0x1001) {
          if (uVar11 == 0x1000) {
            uVar9 = ((ushort)(uVar5 >> 0xd) & 1) + uVar9;
          }
        }
        else {
          uVar9 = uVar9 + 1;
        }
      }
    }
  }
  else {
    uVar9 = (ushort)((uint)fVar1 >> 0xd) & 0x1ff | 0x7e00;
  }
  return uVar9 | (ushort)((uint)fVar1 >> 0x10) & 0x8000;
}

