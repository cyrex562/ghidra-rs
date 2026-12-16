
u16 __fmodh(u16 a,u16 b)

{
  uint uVar1;
  float fVar2;
  int iVar3;
  short sVar4;
  undefined6 in_register_00000018;
  ulonglong uVar5;
  undefined6 in_register_00000020;
  ulonglong uVar6;
  float fVar7;
  ushort uVar8;
  uint uVar9;
  uint uVar10;
  double dVar11;
  
  uVar6 = CONCAT62(in_register_00000020,b);
  uVar5 = CONCAT62(in_register_00000018,a);
                    /* Unresolved local var: u16 a@[???]
                       Unresolved local var: u16 aRep@[???]
                       Unresolved local var: u32 dstMinNormal@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u32 absResult@[???]
                       Unresolved local var: u32 result@[???] */
  uVar9 = a & 0x7fff;
  if ((uVar9 - 0x400 & 0xffff) < 0x7800) {
    uVar9 = ((uint)((uVar5 & 0xffffffff) << 0xd) & 0xfffe000) + 0x38000000;
  }
  else if (uVar9 < 0x7c00) {
    if ((a & 0x7fff) == 0) {
      uVar9 = 0;
    }
    else {
      iVar3 = (int)LZCOUNT((uint)((uVar5 & 0xffffffff) << 0x10) & 0x7fff0000);
      uVar9 = uVar9 << (iVar3 + 0x28U & 0x1f) ^ 0x800000 |
              0x38800000 - ((iVar3 + 0x1b) * 0x800000 & 0xf800000U);
    }
  }
  else {
    uVar9 = (uint)((uVar5 & 0xffffffff) << 0xd) | 0x7f800000;
  }
                    /* Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u32 absResult@[???]
                       Unresolved local var: u32 dstMinNormal@[???]
                       Unresolved local var: u16 a@[???]
                       Unresolved local var: u16 aRep@[???]
                       Unresolved local var: u32 result@[???] */
  uVar1 = b & 0x7fff;
  dVar11 = (double)(float)(uVar9 | (uint)((uVar5 & 0xffffffff) << 0x10) & 0x80000000);
  if ((uVar1 - 0x400 & 0xffff) < 0x7800) {
    uVar9 = ((uint)((uVar6 & 0xffffffff) << 0xd) & 0xfffe000) + 0x38000000;
  }
  else if (uVar1 < 0x7c00) {
    if ((b & 0x7fff) == 0) {
      uVar9 = 0;
    }
    else {
      iVar3 = (int)LZCOUNT((uint)((uVar6 & 0xffffffff) << 0x10) & 0x7fff0000);
      uVar9 = uVar1 << (iVar3 + 0x28U & 0x1f) ^ 0x800000 |
              0x38800000 - ((iVar3 + 0x1b) * 0x800000 & 0xf800000U);
    }
  }
  else {
    uVar9 = (uint)((uVar6 & 0xffffffff) << 0xd) | 0x7f800000;
  }
  fmod_f32((f32)((ulonglong)dVar11 >> 0x20),
           (f32)((ulonglong)
                 (double)(float)(uVar9 | (uint)((uVar6 & 0xffffffff) << 0x10) & 0x80000000) >> 0x20)
          );
  fVar2 = (float)dVar11;
                    /* Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u32 aRep@[???]
                       Unresolved local var: u32 sign@[???]
                       Unresolved local var: u32 aAbs@[???]
                       Unresolved local var: u16 absResult@[???] */
  fVar7 = ABS(fVar2);
  if ((int)fVar7 + 0xc7800000U < (int)fVar7 + 0xb8800000U) {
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
  else if ((uint)fVar7 < 0x7f800001) {
    uVar9 = (uint)fVar2 >> 0x17 & 0xff;
    uVar8 = 0x7c00;
    if (uVar9 < 0x8f) {
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u32 shift@[???]
                       Unresolved local var: u32 significand@[???] */
      uVar8 = 0;
      if (0x71 - uVar9 < 0x18) {
                    /* Unresolved local var: u32 sticky@[???]
                       Unresolved local var: u32 roundBits@[???] */
        uVar10 = (uint)fVar2 & 0x7fffff | 0x800000;
        uVar1 = uVar10 >> (0x71 - uVar9 & 0x3f);
        uVar9 = uVar1 & 0x1fff | (uint)(uVar10 << (uVar9 + 0xf & 0x1f) != 0);
        uVar8 = (ushort)(uVar1 >> 0xd);
        if (uVar9 < 0x1001) {
          if (uVar9 == 0x1000) {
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

