
/* WARNING: Unknown calling convention */

u16 __truncdfhf2(f64 a)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  longlong lVar4;
  bool bVar5;
  bool bVar6;
  bool bVar7;
  bool bVar8;
  bool bVar9;
  ulonglong uVar10;
  uint uVar11;
  ushort uVar12;
  short sVar14;
  uint uVar13;
  uint uVar15;
  uint local_10;
  uint uStack_c;
  
  local_10 = (uint)((ulonglong)a >> 0x20);
                    /* Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u64 aRep@[???]
                       Unresolved local var: u64 sign@[???]
                       Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u16 absResult@[???] */
  uVar11 = local_10 & 0x7fffffff;
  uStack_c = SUB84(a,0);
  uVar10 = (ulonglong)a & 0xffffffff;
  if (uVar11 + 0xbf100000 <= uVar11 + 0xc0f00000) {
    bVar5 = uVar10 != 0;
    if (uVar11 != 0x7ff00000) {
      bVar5 = 0x7ff00000 < uVar11;
    }
    if (bVar5) {
      uVar12 = (ushort)(local_10 >> 10) & 0x1ff | 0x7e00;
      goto LAB_0007f9a8;
    }
    uVar11 = local_10 >> 0x14 & 0x7ff;
    uVar12 = 0x7c00;
    if (0x40e < uVar11) goto LAB_0007f9a8;
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u32 shift@[???]
                       Unresolved local var: u64 significand@[???] */
    uVar13 = -uVar11 + 0x3f1;
    uVar12 = 0;
    if (0x34 < uVar13) goto LAB_0007f9a8;
                    /* Unresolved local var: u64 sticky@[???]
                       Unresolved local var: u64 denormalizedSignificand@[???]
                       Unresolved local var: u64 roundBits@[???] */
    uVar15 = local_10 & 0xfffff | 0x100000;
    uVar3 = uVar11 + 0xf & 0x3f;
    uVar2 = uStack_c >> (uVar13 & 0x3f);
    bVar6 = uStack_c << uVar3 == 0;
    bVar8 = uVar15 << uVar3 == 0;
    bVar9 = uStack_c >> (0x20 - uVar3 & 0x3f) == 0;
    bVar7 = uStack_c << (uVar3 - 0x20 & 0x3f) == 0;
    uVar3 = uVar15 >> (uVar13 & 0x3f);
    uVar11 = uVar15 >> (-uVar11 + 0x3d1 & 0x3f);
    iVar1 = uVar15 << (0x20 - uVar13 & 0x3f);
    uVar13 = uVar3 & 0x3ff;
    bVar5 = true;
    if (uVar13 < 0x201) {
      if (uVar13 != 0x200) goto LAB_0007f95c;
LAB_0007f980:
      if (((uVar2 == 0 && iVar1 == 0) && uVar11 == 0) && (bVar6 && ((bVar8 && bVar9) && bVar7)))
      goto LAB_0007f994;
    }
    else {
      bVar5 = false;
      if (uVar13 == 0x200) goto LAB_0007f980;
LAB_0007f95c:
      if (bVar5) {
LAB_0007f994:
        uVar12 = (ushort)(uVar3 >> 10);
        if ((((uVar2 == 0 && iVar1 == 0) && uVar11 == 0) && (bVar6 && ((bVar8 && bVar9) && bVar7)))
            && uVar13 == 0x200) {
          uVar12 = ((ushort)(uVar3 >> 10) & 1) + uVar12;
        }
        goto LAB_0007f9a8;
      }
    }
    uVar12 = (short)(uVar3 >> 10) + 1;
    goto LAB_0007f9a8;
  }
                    /* Unresolved local var: u64 roundBits@[???] */
  uVar11 = local_10 & 0x3ff;
  bVar5 = true;
  if (uVar11 < 0x201) {
    bVar5 = false;
    lVar4 = -(ulonglong)(uVar10 == 0) - (uVar10 - 1);
    if (uVar11 != 0x200) goto LAB_0007f898;
LAB_0007f830:
    sVar14 = (short)(local_10 >> 10);
    if ((uVar10 + lVar4 & 0xffffffff) == 0) {
LAB_0007f8a8:
      uVar12 = sVar14 + 0x4000;
      if (uVar10 == 0 && uVar11 == 0x200) {
        uVar12 = uVar12 + ((ushort)(local_10 >> 10) & 1);
      }
      goto LAB_0007f9a8;
    }
  }
  else {
    lVar4 = (1 - uVar10) - (ulonglong)(uVar10 == 0);
    if (uVar11 == 0x200) goto LAB_0007f830;
LAB_0007f898:
    sVar14 = (short)(local_10 >> 10);
    if (!bVar5) goto LAB_0007f8a8;
  }
  uVar12 = sVar14 + 0x4001;
LAB_0007f9a8:
  return uVar12 | (ushort)((ulonglong)a >> 0x30) & 0x8000;
}

