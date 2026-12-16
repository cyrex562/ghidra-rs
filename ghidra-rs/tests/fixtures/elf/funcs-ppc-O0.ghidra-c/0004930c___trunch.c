
u16 __trunch(u16 x)

{
  uint uVar1;
  short sVar2;
  undefined6 in_register_00000018;
  ulonglong uVar3;
  uint uVar4;
  ulonglong uVar5;
  ushort uVar6;
  longlong lVar7;
  uint uVar8;
  uint uVar9;
  
                    /* Unresolved local var: u16 a@[???]
                       Unresolved local var: u16 aRep@[???]
                       Unresolved local var: u32 dstMinNormal@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u32 absResult@[???]
                       Unresolved local var: u16 sign@[???] */
  uVar4 = x & 0x7fff;
  if ((uVar4 - 0x400 & 0xffff) < 0x7800) {
    uVar5 = ((ulonglong)x & 0x7fff) * 0x2000 + 0x38000000;
  }
  else if (uVar4 < 0x7c00) {
    if ((x & 0x7fff) == 0) {
      uVar5 = 0;
    }
    else {
      lVar7 = LZCOUNT((uint)((CONCAT62(in_register_00000018,x) & 0xffffffff) << 0x10) & 0x7fff0000);
      uVar5 = (ulonglong)(uVar4 << ((int)lVar7 + 0x28U & 0x1f)) ^ 0x800000 |
              0x38800000 - ((lVar7 + 0x1b) * 0x800000 & 0xf800000U);
    }
  }
  else {
    uVar5 = (CONCAT62(in_register_00000018,x) & 0x7ffff) << 0xd | 0x7f800000;
  }
  uVar3 = uVar5 | ((ulonglong)x & 0x8000) << 0x10;
  uVar4 = (uint)uVar3;
                    /* Unresolved local var: i32 e@[???]
                       Unresolved local var: u32 m@[???] */
  uVar5 = (uVar5 & 0xffffffff) >> 0x17 & 0xff;
  if (uVar5 < 0x96) {
    uVar8 = 1;
    if (0x7e < uVar5) {
      uVar8 = (int)uVar5 - 0x76;
    }
    uVar8 = 0xffffffff >> (uVar8 & 0x3f);
    if ((uVar8 & uVar3) != 0) {
      uVar4 = uVar4 & ~uVar8;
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
  uVar8 = uVar4 & 0x7fffffff;
  if (uVar8 + 0xc7800000 < uVar8 + 0xb8800000) {
                    /* Unresolved local var: u32 roundBits@[???] */
    sVar2 = (short)(uVar4 >> 0xd);
    if ((uVar4 & 0x1fff) < 0x1001) {
      uVar6 = sVar2 + 0x4000;
      if ((uVar4 & 0x1fff) == 0x1000) {
        uVar6 = uVar6 + ((ushort)(uVar4 >> 0xd) & 1);
      }
    }
    else {
      uVar6 = sVar2 + 0x4001;
    }
  }
  else if (uVar8 < 0x7f800001) {
    uVar8 = uVar4 >> 0x17 & 0xff;
    uVar6 = 0x7c00;
    if (uVar8 < 0x8f) {
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u32 shift@[???]
                       Unresolved local var: u32 significand@[???] */
      uVar6 = 0;
      if (0x71 - uVar8 < 0x18) {
                    /* Unresolved local var: u32 sticky@[???]
                       Unresolved local var: u32 roundBits@[???] */
        uVar9 = uVar4 & 0x7fffff | 0x800000;
        uVar1 = uVar9 >> (0x71 - uVar8 & 0x3f);
        uVar8 = uVar1 & 0x1fff | (uint)(uVar9 << (uVar8 + 0xf & 0x1f) != 0);
        uVar6 = (ushort)(uVar1 >> 0xd);
        if (uVar8 < 0x1001) {
          if (uVar8 == 0x1000) {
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
    uVar6 = (ushort)(uVar4 >> 0xd) & 0x1ff | 0x7e00;
  }
  return uVar6 | (ushort)(uVar4 >> 0x10) & 0x8000;
}

