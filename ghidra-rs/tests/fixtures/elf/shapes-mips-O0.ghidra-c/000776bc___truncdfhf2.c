
u16 __truncdfhf2(f64 a)

{
  bool bVar1;
  ushort uVar2;
  uint uVar3;
  ushort uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  
  uVar10 = SUB84(a,0);
  uVar11 = (uint)((ulonglong)a >> 0x20);
                    /* Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u64 aRep@[???]
                       Unresolved local var: u16 absResult@[???]
                       Unresolved local var: u64 sign@[???]
                       Unresolved local var: u64 aAbs@[???] */
  uVar8 = uVar11 & 0x7fffffff;
  if (uVar8 + 0xc0f00000 < uVar8 + 0xbf100000) {
                    /* Unresolved local var: u64 roundBits@[???] */
    uVar9 = uVar11 & 0x3ff ^ 0x200;
    bVar1 = 0x200 < (uVar11 & 0x3ff);
    if (uVar9 == 0) {
      bVar1 = uVar10 != 0;
    }
    uVar2 = (ushort)(uVar8 >> 10);
    if (bVar1) {
      uVar4 = uVar2 + 0x4001;
    }
    else {
      uVar4 = uVar2 + 0x4000;
      if (uVar10 == 0 && uVar9 == 0) {
        uVar4 = uVar4 + (uVar2 & 1);
      }
    }
  }
  else {
    bVar1 = 0x7ff00000 < uVar8;
    if (uVar8 == 0x7ff00000) {
      bVar1 = uVar10 != 0;
    }
    if (bVar1) {
      uVar4 = (ushort)((uVar11 & 0x7ffff) >> 10) | 0x7e00;
    }
    else {
      uVar8 = uVar8 >> 0x14;
      uVar4 = 0x7c00;
      if (uVar8 < 0x40f) {
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u32 shift@[???]
                       Unresolved local var: u64 significand@[???] */
        uVar9 = 0x3f1 - uVar8;
        uVar4 = 0;
        if (uVar9 < 0x35) {
                    /* Unresolved local var: u64 sticky@[???]
                       Unresolved local var: u64 denormalizedSignificand@[???]
                       Unresolved local var: u64 roundBits@[???] */
          uVar8 = uVar8 + 0xf;
          uVar5 = uVar11 & 0xfffff | 0x100000;
          uVar3 = uVar10 << (uVar8 & 0x1f);
          uVar6 = uVar5 >> (uVar9 & 0x1f);
          uVar7 = uVar6;
          uVar11 = (uVar5 << 1) << ((uVar9 ^ 0x1f) & 0x1f) | uVar10 >> (uVar9 & 0x1f);
          if ((uVar9 & 0x20) != 0) {
            uVar7 = 0;
            uVar11 = uVar6;
          }
          uVar9 = uVar3;
          uVar10 = uVar5 << (uVar8 & 0x1f) | (uVar10 >> 1) >> ((uVar8 & 0x3f ^ 0x1f) & 0x1f);
          if ((uVar8 & 0x20) != 0) {
            uVar9 = 0;
            uVar10 = uVar3;
          }
          uVar8 = uVar7 & 0x3ff ^ 0x200;
          bVar1 = (uVar7 & 0x3ff) < 0x200;
          if (uVar8 == 0) {
            bVar1 = uVar11 == 0 && (uVar9 == 0 && uVar10 == 0);
          }
          uVar4 = (ushort)(uVar7 >> 10);
          if (bVar1) {
            if ((uVar11 == 0 && (uVar9 == 0 && uVar10 == 0)) && uVar8 == 0) {
              uVar4 = (uVar4 & 1) + uVar4;
            }
          }
          else {
            uVar4 = uVar4 + 1;
          }
        }
      }
    }
  }
  return uVar4 | (ushort)((ulonglong)a >> 0x30) & 0x8000;
}

