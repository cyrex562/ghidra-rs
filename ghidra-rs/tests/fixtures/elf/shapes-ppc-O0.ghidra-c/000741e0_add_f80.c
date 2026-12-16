
/* WARNING: Removing unreachable block (ram,0x000744dc) */

void add_f80(f80 *a,f80 *b)

{
  ushort uVar1;
  ushort uVar2;
  uint uVar3;
  uint uVar4;
  bool bVar5;
  bool bVar6;
  uint uVar7;
  uint uVar8;
  bool bVar9;
  ulonglong uVar10;
  f80 *in__r5;
  uint uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  int iVar16;
  int iVar17;
  ulonglong uVar18;
  undefined4 uVar19;
  int iVar20;
  ulonglong uVar21;
  ulonglong uVar22;
  uint uVar23;
  uint uVar24;
  uint uVar25;
  ulonglong uVar26;
  int local_140 [13];
  int local_10c [8];
  int local_ec [23];
  f80 local_90;
  f80 local_80;
  f80 local_70;
  f80 local_60;
  f80 local_50;
  f80 local_40 [4];
  
                    /* Unresolved local var: u80 aRep@[???]
                       Unresolved local var: u80 aAbs@[???]
                       Unresolved local var: u80 bAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u80 signBit@[???]
                       Unresolved local var: u80 integerBit@[???]
                       Unresolved local var: u80 quietBit@[???]
                       Unresolved local var: u80 significandMask@[???]
                       Unresolved local var: u80 absMask@[???]
                       Unresolved local var: u80 qnanRep@[???]
                       Unresolved local var: u80 infRep@[???]
                       Unresolved local var: i32 aExponent@[???]
                       Unresolved local var: i32 bExponent@[???]
                       Unresolved local var: u80 aSignificand@[???]
                       Unresolved local var: u80 bSignificand@[???]
                       Unresolved local var: u32 align@[???]
                       Unresolved local var: u80 roundGuardSticky@[???]
                       Unresolved local var: u80 result@[???] */
  uVar1 = *(ushort *)((int)b + 8);
  uVar11 = (uint)uVar1;
  uVar15 = (ulonglong)*(uint *)b;
  uVar23 = *(uint *)((int)b + 4);
  uVar18 = (ulonglong)uVar23;
  uVar4 = uVar1 & 0x7fff;
  uVar3 = (uVar4 - 0x8000) + (uint)(0x7fffffff < uVar15) & 0xffff;
  if (((uVar15 - 0x80000000 ^ 0x80000000) & 0xffffffff) == 0) {
    uVar26 = (ulonglong)(uVar23 == 0);
    uVar2 = *(ushort *)((int)in__r5 + 8);
  }
  else {
    uVar26 = (~(uVar15 - 0x80000000) & 0xffffffff) >> 0x1f;
    uVar2 = *(ushort *)((int)in__r5 + 8);
  }
  uVar8 = (uint)uVar2;
  uVar12 = (ulonglong)*(uint *)in__r5;
  uVar7 = uVar8 & 0x7fff;
  if (uVar3 != 0x8000) {
    uVar26 = (ulonglong)(uVar3 < 0x8000);
  }
  uVar3 = *(uint *)((int)in__r5 + 4);
  uVar13 = (ulonglong)uVar3;
  uVar24 = (uVar7 - 0x8000) + (uint)(0x7fffffff < uVar12);
  if (uVar26 != 0) {
LAB_00074418:
    bVar6 = true;
    bVar5 = true;
    if (uVar4 < 0x8000) {
      if (0x80000000 < uVar15) goto LAB_000744ec;
LAB_00074434:
      if (uVar15 == 0x80000000) goto LAB_000744fc;
LAB_00074440:
      if (uVar4 != 0x7fff) goto LAB_00074508;
LAB_00074448:
      if (bVar6) goto LAB_00074514;
    }
    else {
      bVar5 = false;
      if (uVar15 < 0x80000001) goto LAB_00074434;
LAB_000744ec:
      bVar6 = false;
      if (uVar15 != 0x80000000) goto LAB_00074440;
LAB_000744fc:
      bVar6 = uVar23 == 0;
      if (uVar4 == 0x7fff) goto LAB_00074448;
LAB_00074508:
      if (bVar5) {
LAB_00074514:
        bVar5 = true;
        bVar6 = true;
        if (uVar12 < 0x80000001) {
          if (uVar12 == 0x80000000) goto LAB_0007457c;
LAB_0007452c:
          if (0x7fff < uVar7) goto LAB_0007458c;
LAB_00074534:
          if (uVar7 != 0x7fff) goto LAB_00074598;
LAB_0007453c:
          if (bVar6) goto LAB_000745a4;
        }
        else {
          bVar6 = false;
          if (uVar12 != 0x80000000) goto LAB_0007452c;
LAB_0007457c:
          bVar6 = uVar3 == 0;
          if (uVar7 < 0x8000) goto LAB_00074534;
LAB_0007458c:
          bVar5 = false;
          if (uVar7 == 0x7fff) goto LAB_0007453c;
LAB_00074598:
          if (bVar5) {
LAB_000745a4:
            if ((uVar18 == 0 && uVar4 == 0x7fff) && uVar15 == 0xffffffff80000000) {
              if ((uVar3 == uVar23 && (uVar2 ^ uVar1) == 0x8000) && *(uint *)in__r5 == *(uint *)b) {
                b = (f80 *)&__anon_939538066;
              }
              in__r5 = b;
              goto LAB_00074bfc;
            }
            if ((uVar13 == 0 && uVar7 == 0x7fff) && uVar12 == 0xffffffff80000000) goto LAB_00074bfc;
            if ((uVar18 == 0 && (uVar1 & 0x7fff) == 0) && uVar15 == 0) {
              if ((uVar13 == 0 && (uVar2 & 0x7fff) == 0) && uVar12 == 0) {
                in__r5 = &local_70;
              }
              goto LAB_00074bfc;
            }
            in__r5 = b;
            if ((uVar13 == 0 && (uVar2 & 0x7fff) == 0) && uVar12 == 0) goto LAB_00074bfc;
            goto LAB_00074334;
          }
        }
        in__r5 = &local_80;
        goto LAB_00074bfc;
      }
    }
    in__r5 = &local_90;
    goto LAB_00074bfc;
  }
  uVar26 = uVar12 - 0x80000000 & 0xffffffff;
  bVar6 = true;
  bVar5 = true;
  if (uVar26 < 0x80000000) {
    if (uVar13 != 0) goto LAB_00074300;
LAB_000742c4:
    bVar9 = true;
    if (uVar26 != 0x80000000) goto LAB_00074310;
LAB_000742d0:
    bVar5 = bVar9;
    if (0x7fff < (uVar24 & 0xffff)) goto LAB_0007431c;
LAB_000742d8:
    if ((uVar24 & 0xffff) != 0x8000) goto LAB_00074328;
LAB_000742e0:
    if (bVar5) goto LAB_00074418;
  }
  else {
    bVar5 = false;
    if (uVar13 == 0) goto LAB_000742c4;
LAB_00074300:
    bVar9 = false;
    if (uVar26 == 0x80000000) goto LAB_000742d0;
LAB_00074310:
    if ((uVar24 & 0xffff) < 0x8000) goto LAB_000742d8;
LAB_0007431c:
    bVar6 = false;
    if ((uVar24 & 0xffff) == 0x8000) goto LAB_000742e0;
LAB_00074328:
    if (bVar6) goto LAB_00074418;
  }
LAB_00074334:
  uVar26 = 0;
  bVar6 = true;
  bVar5 = true;
  if (uVar15 < uVar12) {
    if (uVar13 <= uVar23) goto LAB_00074478;
LAB_00074354:
    bVar9 = true;
    if (uVar12 != uVar15) goto LAB_00074480;
LAB_00074358:
    bVar5 = bVar9;
    if (uVar7 <= uVar4) goto LAB_0007448c;
LAB_00074360:
    if (uVar7 != uVar4) goto LAB_00074498;
LAB_00074368:
    if (!bVar5) goto LAB_000744d4;
LAB_00074390:
    uVar10 = uVar18;
    uVar14 = uVar12;
    uVar18 = uVar13;
    uVar12 = uVar15;
    uVar23 = (uint)uVar1;
    uVar11 = uVar8;
  }
  else {
    bVar5 = false;
    if (uVar23 < uVar13) goto LAB_00074354;
LAB_00074478:
    bVar9 = false;
    if (uVar12 == uVar15) goto LAB_00074358;
LAB_00074480:
    if (uVar4 < uVar7) goto LAB_00074360;
LAB_0007448c:
    bVar6 = false;
    if (uVar7 == uVar4) goto LAB_00074368;
LAB_00074498:
    if (bVar6) goto LAB_00074390;
LAB_000744d4:
    uVar10 = uVar13;
    uVar14 = uVar15;
    uVar23 = uVar8;
  }
  uVar15 = (ulonglong)uVar11 & 0x7fff;
  uVar13 = (ulonglong)uVar23 & 0x7fff;
  if ((uVar11 & 0x7fff) == 0) {
                    /* Unresolved local var: u80 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
    if (uVar14 == 0) {
      uVar15 = LZCOUNT((int)uVar18) + 0x20;
    }
    else {
      uVar15 = LZCOUNT((int)uVar14);
    }
    uVar7 = (uint)(uVar15 >> 3) & 0xc;
    uVar4 = *(uint *)((int)local_ec + uVar7 + 8);
    uVar11 = (uint)uVar15 & 0x1f;
    uVar3 = *(uint *)((int)local_ec + uVar7 + 4);
    uVar18 = (ulonglong)(uVar4 << uVar11);
    uVar14 = (ulonglong)(uVar3 << uVar11 | uVar4 >> (0x20 - uVar11 & 0x3f));
    uVar21 = (ulonglong)
             (*(int *)((int)local_ec + uVar7) << uVar11 | uVar3 >> (0x20 - uVar11 & 0x3f)) & 0xffff;
    uVar15 = 1 - uVar15;
  }
  else {
    uVar21 = 0;
  }
  if ((uVar23 & 0x7fff) == 0) {
                    /* Unresolved local var: u80 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
    if (uVar12 == 0) {
      uVar13 = LZCOUNT((int)uVar10) + 0x20;
    }
    else {
      uVar13 = LZCOUNT((int)uVar12);
    }
    uVar11 = (uint)(uVar13 >> 3) & 0xc;
    uVar23 = *(uint *)((int)local_10c + uVar11 + 8);
    uVar3 = (uint)uVar13 & 0x1f;
    uVar4 = *(uint *)((int)local_10c + uVar11 + 4);
    uVar10 = (ulonglong)(uVar23 << uVar3);
    uVar12 = (ulonglong)(uVar4 << uVar3 | uVar23 >> (0x20 - uVar3 & 0x3f));
    uVar26 = (ulonglong)
             (*(int *)((int)local_10c + uVar11) << uVar3 | uVar4 >> (0x20 - uVar3 & 0x3f)) & 0xffff;
    uVar13 = 1 - uVar13;
  }
  iVar16 = (int)uVar15;
  uVar22 = (uVar12 & 0x1fffffff) << 3 | uVar10 >> 0x1d;
  uVar10 = (uVar10 & 0x1fffffff) << 3;
  uVar26 = (uVar26 & 0x1fff) << 3 | uVar12 >> 0x1d | 4;
  if ((uVar15 & 0xffffffff) != (uVar13 & 0xffffffff)) {
    uVar15 = uVar15 - uVar13;
    if ((uVar15 & 0xffffffff) < 0x50) {
                    /* Unresolved local var: u80 sticky@[???] */
      uVar8 = (uint)((0x50 - uVar15 & 0xffffffff) >> 3) & 0xc;
      uVar23 = *(uint *)((int)local_140 + uVar8 + 0x1c);
      uVar4 = *(uint *)((int)local_140 + uVar8 + 0x18);
      uVar7 = (uint)(0x50 - uVar15) & 0x1f;
      iVar17 = -((uint)((uVar15 & 0xffffffff) >> 3) & 0xc);
      uVar3 = *(uint *)((int)local_140 + iVar17 + 8);
      uVar11 = *(uint *)((int)local_140 + iVar17 + 4);
      uVar24 = (uint)uVar15 & 0x1f;
      uVar25 = 0x20 - uVar24;
      uVar22 = (ulonglong)(uVar11 << (uVar25 & 0x3f) | uVar3 >> uVar24);
      uVar10 = (ulonglong)
               (uVar3 << (uVar25 & 0x3f) | *(uint *)((int)local_140 + iVar17 + 0xc) >> uVar24) |
               (ulonglong)
               ((uVar23 << uVar7 != 0 ||
                ((*(int *)((int)local_140 + uVar8 + 0x14) << uVar7 | uVar4 >> (0x20 - uVar7 & 0x3f))
                & 0xffff) != 0) || (uVar4 << uVar7 != 0 || uVar23 >> (0x20 - uVar7 & 0x3f) != 0));
      uVar26 = (ulonglong)(*(int *)((int)local_140 + iVar17) << (uVar25 & 0x3f) | uVar11 >> uVar24)
               & 0xffff;
    }
    else {
      uVar10 = 1;
      uVar26 = 0;
      uVar22 = 0;
    }
  }
  uVar12 = (uVar14 & 0x1fffffff) << 3 | uVar18 >> 0x1d;
  uVar15 = (uVar18 & 0x1fffffff) * 8;
  uVar18 = (uVar21 & 0x1fff) << 3 | uVar14 >> 0x1d | 4;
  if ((short)(uVar2 ^ uVar1) >> 0x1f < 0) {
    uVar13 = uVar15 - uVar10;
    uVar14 = uVar12 - (uVar22 + (uVar15 < uVar10));
    uVar21 = uVar18 - (uVar26 + (uVar12 < uVar22 || uVar12 - uVar22 < (ulonglong)(uVar15 < uVar10)))
    ;
    if ((uVar15 == uVar10 && uVar18 == uVar26) && uVar12 == uVar22) {
      in__r5 = (f80 *)&__anon_939529751;
      goto LAB_00074bfc;
    }
    uVar18 = uVar21 & 0xffff;
    if ((uVar18 == 4) || (3 < uVar18)) goto LAB_00074940;
                    /* Unresolved local var: i32 shift@[???] */
    uVar15 = (uVar21 & 0xffff) << 0x10 | (uVar14 & 0xffffffff) >> 0x10;
    if (uVar15 == 0) {
      iVar17 = (int)LZCOUNT((uint)((uVar14 & 0xffffffff) << 0x10) | (uint)(uVar13 >> 0x10) & 0xffff)
               + 0x20;
      uVar19 = (undefined4)((uVar13 & 0xffff) << 0x10);
      if ((uVar13 & 0xffff) == 0) goto LAB_00074974;
LAB_000748f0:
      iVar20 = (int)LZCOUNT(uVar19);
    }
    else {
      iVar17 = (int)LZCOUNT((int)uVar15);
      uVar19 = (undefined4)((uVar13 & 0xffff) << 0x10);
      if ((uVar13 & 0xffff) != 0) goto LAB_000748f0;
LAB_00074974:
      iVar20 = 0x40;
    }
    if (((uVar13 | uVar14) & 0xffffffff) >> 0x10 == 0 && ((uVar14 & 0xffff) == 0 && uVar18 == 0)) {
      iVar17 = iVar20 + 0x40;
    }
    iVar16 = iVar16 - (iVar17 + -0xd);
  }
  else {
    if ((uVar26 + uVar18 +
         (ulonglong)
         (CARRY8(uVar12,(ulonglong)CARRY8(uVar10,uVar15)) ||
         CARRY8(uVar22,uVar12 + CARRY8(uVar10,uVar15))) & 8) != 0) {
                    /* Unresolved local var: u80 sticky@[???] */
      iVar16 = iVar16 + 1;
    }
LAB_00074940:
    if (0x7ffe < iVar16) {
      in__r5 = &local_60;
      goto LAB_00074bfc;
    }
  }
  if (iVar16 < 1) {
    in__r5 = &local_50;
  }
  else {
    in__r5 = local_40;
  }
LAB_00074bfc:
  uVar23 = *(uint *)((int)in__r5 + 8);
  *(uint *)((int)a + 0xc) = *(uint *)((int)in__r5 + 0xc);
  uVar4 = *(uint *)((int)in__r5 + 4);
  uVar3 = *(uint *)in__r5;
  *(uint *)((int)a + 8) = uVar23;
  *(uint *)((int)a + 4) = uVar4;
  *(uint *)a = uVar3;
  return;
}

