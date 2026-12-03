
u16 __aeabi_d2h(u64 a)

{
  ushort uVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  ushort uVar9;
  
  uVar5 = (uint)(a >> 0x20);
  uVar2 = (uint)a;
                    /* Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u64 aRep@[???]
                       Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u16 absResult@[???]
                       Unresolved local var: u64 sign@[???] */
  uVar6 = uVar5 & 0x7fffffff;
  if (uVar6 + 0xc0f00000 < uVar6 + 0xbf100000) {
                    /* Unresolved local var: u64 roundBits@[???] */
    uVar5 = uVar5 & 0x3ff;
    uVar1 = (ushort)(uVar6 >> 10);
    if (uVar5 < 0x200 || 0x200 - uVar5 < (uint)(uVar2 == 0)) {
      uVar9 = (short)(uVar6 >> 10) + 0x4000;
      if (uVar2 == 0 && uVar5 == 0x200) {
        uVar9 = uVar9 + (uVar1 & 1);
      }
    }
    else {
      uVar9 = uVar1 + 0x4001;
    }
  }
  else if (uVar6 < 0x7ff00000 || 0x7ff00000 - uVar6 < (uint)(uVar2 == 0)) {
    uVar9 = 0x7c00;
    if (uVar6 < 0x40f00000) {
                    /* Unresolved local var: u32 shift@[???]
                       Unresolved local var: u64 significand@[???] */
      uVar8 = -(uVar6 >> 0x14) + 0x3f1;
      uVar9 = 0;
      if (uVar8 < 0x35) {
                    /* Unresolved local var: u64 sticky@[???]
                       Unresolved local var: u64 denormalizedSignificand@[???]
                       Unresolved local var: u64 roundBits@[???] */
        uVar3 = (uVar6 >> 0x14) + 0xf & 0x3f;
        uVar7 = uVar5 & 0xfffff | 0x100000;
        uVar5 = uVar2 >> (0x20 - uVar3 & 0xff) | uVar7 << uVar3;
        iVar4 = uVar2 << uVar3;
        if (-1 < (int)(uVar3 - 0x20)) {
          iVar4 = 0;
          uVar5 = uVar2 << (uVar3 - 0x20 & 0xff);
        }
        uVar2 = uVar2 >> (uVar8 & 0xff) | uVar7 << (0x20 - uVar8 & 0xff);
        uVar6 = -(uVar6 >> 0x14) + 0x3d1;
        if (-1 < (int)uVar6) {
          uVar2 = uVar7 >> (uVar6 & 0xff);
        }
        uVar7 = uVar7 >> (uVar8 & 0xff);
        if (-1 < (int)uVar6) {
          uVar7 = 0;
        }
        uVar9 = (ushort)(uVar7 >> 10);
        uVar7 = uVar7 & 0x3ff;
        if (uVar7 < 0x201 && (uint)(uVar2 != 0 || (iVar4 != 0 || uVar5 != 0)) <= uVar7 - 0x200) {
          if ((uVar2 == 0 && (iVar4 == 0 && uVar5 == 0)) && uVar7 == 0x200) {
            uVar9 = (uVar9 & 1) + uVar9;
          }
        }
        else {
          uVar9 = uVar9 + 1;
        }
      }
    }
  }
  else {
    uVar9 = (ushort)(uVar6 >> 10) & 0x1ff | 0x7e00;
  }
  return uVar9 | (ushort)(a >> 0x30) & 0x8000;
}

