
void sincosh(u16 x,u16 *r_sin,u16 *r_cos)

{
  uint uVar1;
  int iVar2;
  short sVar3;
  undefined6 in_register_00000018;
  ulonglong uVar4;
  uint uVar5;
  ushort uVar6;
  ushort uVar7;
  uint uVar8;
  uint local_14;
  uint local_10;
  
                    /* Unresolved local var: f16 c@[???] */
  uVar4 = CONCAT62(in_register_00000018,x);
                    /* Unresolved local var: f32 c@[???]
                       Unresolved local var: u32 dstMinNormal@[???]
                       Unresolved local var: u16 a@[???]
                       Unresolved local var: u16 aRep@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u32 absResult@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u32 result@[???] */
  uVar5 = x & 0x7fff;
  if ((uVar5 - 0x400 & 0xffff) < 0x7800) {
    uVar5 = ((uint)((uVar4 & 0xffffffff) << 0xd) & 0xfffe000) + 0x38000000;
  }
  else if (uVar5 < 0x7c00) {
    if ((x & 0x7fff) == 0) {
      uVar5 = 0;
    }
    else {
      iVar2 = (int)LZCOUNT((uint)((uVar4 & 0xffffffff) << 0x10) & 0x7fff0000);
      uVar5 = uVar5 << (iVar2 + 0x28U & 0x1f) ^ 0x800000 |
              0x38800000 - ((iVar2 + 0x1b) * 0x800000 & 0xf800000U);
    }
  }
  else {
    uVar5 = (uint)((uVar4 & 0xffffffff) << 0xd) | 0x7f800000;
  }
  sincos_f32((f32)((ulonglong)
                   (double)(float)(uVar5 | (uint)((uVar4 & 0xffffffff) << 0x10) & 0x80000000) >>
                  0x20));
                    /* Unresolved local var: u32 aRep@[???]
                       Unresolved local var: u16 absResult@[???]
                       Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u32 aAbs@[???]
                       Unresolved local var: u32 sign@[???]
                       Unresolved local var: u16 result@[???] */
  uVar5 = local_14 & 0x7fffffff;
  if (uVar5 + 0xc7800000 < uVar5 + 0xb8800000) {
                    /* Unresolved local var: u32 roundBits@[???] */
    sVar3 = (short)(local_14 >> 0xd);
    if ((local_14 & 0x1fff) < 0x1001) {
      uVar6 = sVar3 + 0x4000;
      if ((local_14 & 0x1fff) == 0x1000) {
        uVar6 = uVar6 + ((ushort)(local_14 >> 0xd) & 1);
      }
    }
    else {
      uVar6 = sVar3 + 0x4001;
    }
  }
  else if (uVar5 < 0x7f800001) {
    uVar5 = local_14 >> 0x17 & 0xff;
    uVar6 = 0x7c00;
    if (uVar5 < 0x8f) {
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u32 shift@[???]
                       Unresolved local var: u32 significand@[???] */
      uVar6 = 0;
      if (0x71 - uVar5 < 0x18) {
                    /* Unresolved local var: u32 sticky@[???]
                       Unresolved local var: u32 roundBits@[???] */
        uVar8 = local_14 & 0x7fffff | 0x800000;
        uVar1 = uVar8 >> (0x71 - uVar5 & 0x3f);
        uVar5 = uVar1 & 0x1fff | (uint)(uVar8 << (uVar5 + 0xf & 0x1f) != 0);
        uVar6 = (ushort)(uVar1 >> 0xd);
        if (uVar5 < 0x1001) {
          if (uVar5 == 0x1000) {
            uVar6 = ((ushort)(uVar1 >> 0xd) & 1) + uVar6;
          }
        }
        else {
          uVar6 = uVar6 + 1;
        }
      }
    }
  }
  else {
    uVar6 = (ushort)(local_14 >> 0xd) & 0x1ff | 0x7e00;
  }
                    /* Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u32 aRep@[???]
                       Unresolved local var: u32 sign@[???]
                       Unresolved local var: u32 aAbs@[???]
                       Unresolved local var: u16 absResult@[???] */
  uVar5 = local_10 & 0x7fffffff;
  if (uVar5 + 0xc7800000 < uVar5 + 0xb8800000) {
                    /* Unresolved local var: u32 roundBits@[???] */
    sVar3 = (short)(local_10 >> 0xd);
    if ((local_10 & 0x1fff) < 0x1001) {
      uVar7 = sVar3 + 0x4000;
      if ((local_10 & 0x1fff) == 0x1000) {
        uVar7 = uVar7 + ((ushort)(local_10 >> 0xd) & 1);
      }
    }
    else {
      uVar7 = sVar3 + 0x4001;
    }
  }
  else if (uVar5 < 0x7f800001) {
    uVar5 = local_10 >> 0x17 & 0xff;
    uVar7 = 0x7c00;
    if (uVar5 < 0x8f) {
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u32 shift@[???]
                       Unresolved local var: u32 significand@[???] */
      uVar7 = 0;
      if (0x71 - uVar5 < 0x18) {
                    /* Unresolved local var: u32 sticky@[???]
                       Unresolved local var: u32 roundBits@[???] */
        uVar8 = local_10 & 0x7fffff | 0x800000;
        uVar1 = uVar8 >> (0x71 - uVar5 & 0x3f);
        uVar5 = uVar1 & 0x1fff | (uint)(uVar8 << (uVar5 + 0xf & 0x1f) != 0);
        uVar7 = (ushort)(uVar1 >> 0xd);
        if (uVar5 < 0x1001) {
          if (uVar5 == 0x1000) {
            uVar7 = ((ushort)(uVar1 >> 0xd) & 1) + uVar7;
          }
        }
        else {
          uVar7 = uVar7 + 1;
        }
      }
    }
  }
  else {
    uVar7 = (ushort)(local_10 >> 0xd) & 0x1ff | 0x7e00;
  }
  *r_sin = uVar6 | (ushort)(local_14 >> 0x10) & 0x8000;
  *r_cos = uVar7 | (ushort)(local_10 >> 0x10) & 0x8000;
  return;
}

