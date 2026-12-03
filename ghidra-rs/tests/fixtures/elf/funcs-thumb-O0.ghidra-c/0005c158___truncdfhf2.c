
/* WARNING: Unknown calling convention */

f16 __truncdfhf2(f64 a)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  
  uVar3 = SUB84(a,0);
  uVar8 = (uint)((ulonglong)a >> 0x20);
                    /* Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u64 aRep@[???]
                       Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u16 absResult@[???]
                       Unresolved local var: u64 sign@[???] */
  uVar1 = uVar8 & 0x7fffffff;
  if (uVar1 + 0xc0f00000 < uVar1 + 0xbf100000) {
                    /* Unresolved local var: u64 roundBits@[???] */
    uVar6 = uVar8 & 0x3ff;
    if (uVar6 < 0x200 || 0x200 - uVar6 < (uint)(uVar3 == 0)) {
      uVar4 = (uVar1 >> 10) + 0x4000;
      if (uVar3 == 0 && uVar6 == 0x200) {
        uVar4 = uVar4 + (uVar1 >> 10 & 1);
      }
    }
    else {
      uVar4 = (uVar1 >> 10) + 0x4001;
    }
  }
  else if (uVar1 < 0x7ff00000 || 0x7ff00000 - uVar1 < (uint)(uVar3 == 0)) {
    uVar4 = 0x7c00;
    if (uVar1 < 0x40f00000) {
                    /* Unresolved local var: u32 shift@[???]
                       Unresolved local var: u64 significand@[???] */
      uVar6 = -(uVar1 >> 0x14) + 0x3f1;
      uVar4 = 0;
      if (uVar6 < 0x35) {
                    /* Unresolved local var: u64 sticky@[???]
                       Unresolved local var: u64 denormalizedSignificand@[???]
                       Unresolved local var: u64 roundBits@[???] */
        uVar4 = (uVar1 >> 0x14) + 0xf & 0x3f;
        uVar7 = uVar8 & 0xfffff | 0x100000;
        uVar5 = uVar3 >> (0x20 - uVar4 & 0xff) | uVar7 << uVar4;
        iVar2 = uVar3 << uVar4;
        if (-1 < (int)(uVar4 - 0x20)) {
          uVar5 = uVar3 << (uVar4 - 0x20 & 0xff);
          iVar2 = 0;
        }
        uVar3 = uVar3 >> (uVar6 & 0xff) | uVar7 << (0x20 - uVar6 & 0xff);
        uVar1 = -(uVar1 >> 0x14) + 0x3d1;
        if (-1 < (int)uVar1) {
          uVar3 = uVar7 >> (uVar1 & 0xff);
        }
        uVar7 = uVar7 >> (uVar6 & 0xff);
        if (-1 < (int)uVar1) {
          uVar7 = 0;
        }
        uVar4 = uVar7 >> 10;
        uVar7 = uVar7 & 0x3ff;
        if (uVar7 < 0x201 && (uint)(uVar3 != 0 || (iVar2 != 0 || uVar5 != 0)) <= uVar7 - 0x200) {
          if ((uVar3 == 0 && (iVar2 == 0 && uVar5 == 0)) && uVar7 == 0x200) {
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
    uVar4 = uVar1 >> 10 & 0x1ff | 0x7e00;
  }
  return (f16)(float)(uVar4 | uVar8 >> 0x10 & 0x8000);
}

