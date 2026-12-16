
/* WARNING: Removing unreachable block (ram,0x00070e7c) */
/* WARNING: Removing unreachable block (ram,0x00070f44) */
/* WARNING: Type propagation algorithm not settling */
/* WARNING: Unknown calling convention */

f64 __divdf3(f64 a,f64 b)

{
  uint uVar1;
  bool bVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  ulonglong uVar6;
  longlong lVar7;
  uint uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  int iVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  longlong lVar16;
  ulonglong uVar17;
  ulonglong uVar18;
  ulonglong uVar19;
  ulonglong uVar20;
  ulonglong uVar21;
  longlong lVar22;
  uint local_30;
  uint uStack_2c;
  uint local_28;
  uint uStack_24;
  
  local_28 = (uint)((ulonglong)a >> 0x20);
                    /* Unresolved local var: u64 signBit@[???]
                       Unresolved local var: u64 implicitBit@[???]
                       Unresolved local var: u64 quietBit@[???]
                       Unresolved local var: u64 significandMask@[???]
                       Unresolved local var: u64 absMask@[???]
                       Unresolved local var: u64 exponentMask@[???]
                       Unresolved local var: u64 qnanRep@[???]
                       Unresolved local var: u64 infRep@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u64 aSignificand@[???]
                       Unresolved local var: u64 quotientSign@[???]
                       Unresolved local var: u64 bSignificand@[???]
                       Unresolved local var: u32 bExponent@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u32 q31b@[???]
                       Unresolved local var: u32 recip32@[???]
                       Unresolved local var: u32 correction32@[???]
                       Unresolved local var: i32 quotientExponent@[???]
                       Unresolved local var: u32 q63blo@[???]
                       Unresolved local var: u64 correction@[???]
                       Unresolved local var: u64 reciprocal@[???]
                       Unresolved local var: u32 cLo@[???]
                       Unresolved local var: u32 cHi@[???]
                       Unresolved local var: u64 quotient@[???]
                       Unresolved local var: u64 residual@[???]
                       Unresolved local var: i32 writtenExponent@[???] */
  lVar7 = -1;
  uVar9 = (ulonglong)(local_28 >> 0x14) & 0x7ff;
  local_30 = (uint)((ulonglong)b >> 0x20);
  uStack_24 = SUB84(a,0);
  lVar16 = 0;
  uStack_2c = SUB84(b,0);
  uVar13 = (ulonglong)local_28 & 0xfffff;
  uVar12 = (ulonglong)(local_30 >> 0x14) & 0x7ff;
  uVar6 = (ulonglong)(local_30 ^ local_28) & 0x80000000;
  uVar17 = (ulonglong)local_30 & 0xfffff;
  if (((uVar9 - 0x7ff & 0xffffffff) < 0xfffff802) || ((uVar12 - 0x7ff & 0xffffffff) < 0xfffff802)) {
                    /* Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u64 bAbs@[???] */
    uVar8 = local_28 & 0x7fffffff;
    bVar2 = true;
    if (uVar8 < 0x7ff00001) {
      if (uVar8 == 0x7ff00000) goto LAB_00070b34;
LAB_00070ba4:
      if (!bVar2) {
LAB_00070bac:
        uVar6 = (ulonglong)local_28 | 0x80000;
        goto LAB_00070e08;
      }
    }
    else {
      bVar2 = false;
      if (uVar8 != 0x7ff00000) goto LAB_00070ba4;
LAB_00070b34:
      if (uStack_24 != 0) goto LAB_00070bac;
    }
    bVar2 = true;
    uVar4 = local_30 & 0x7fffffff;
    if (uVar4 < 0x7ff00001) {
      if (uVar4 == 0x7ff00000) goto LAB_00070b64;
LAB_00070c58:
      if (!bVar2) {
LAB_00070c60:
        uVar6 = (ulonglong)local_30 | 0x80000;
        goto LAB_00070e08;
      }
    }
    else {
      bVar2 = false;
      if (uVar4 != 0x7ff00000) goto LAB_00070c58;
LAB_00070b64:
      if (uStack_2c != 0) goto LAB_00070c60;
    }
    uVar10 = (ulonglong)b & 0xffffffff;
    if (((ulonglong)a & 0xffffffff) == 0 && uVar8 == 0x7ff00000) {
      if (uVar10 != 0 || uVar4 != 0x7ff00000) {
        lVar7 = 0;
        uVar6 = uVar6 | 0x7ff00000;
        goto LAB_00070e08;
      }
    }
    else {
      if (uVar10 == 0 && uVar4 == 0x7ff00000) {
        uVar6 = 0;
        goto LAB_00070e08;
      }
      if (((ulonglong)a & 0xffffffff) != 0 || ((ulonglong)a & 0x7fffffff00000000) != 0) {
        if (uVar10 == 0 && ((ulonglong)b & 0x7fffffff00000000) == 0) {
          lVar7 = 0;
          uVar6 = uVar6 | 0x7ff00000;
          goto LAB_00070e08;
        }
        lVar16 = 0;
        if ((uVar8 != 0x100000) && (uVar8 < 0x100000)) {
                    /* Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
          if (((ulonglong)a & 0xfffff00000000) == 0) {
            lVar16 = LZCOUNT(uStack_24) + 0x20;
          }
          else {
            lVar16 = LZCOUNT((int)uVar13);
          }
          uVar10 = lVar16 + 0x75U & 0x7f;
          uVar3 = (uint)uVar10;
          uVar1 = uStack_24 >> (0x20 - uVar3 & 0x3f);
          uVar8 = uStack_24 << (uVar3 - 0x20 & 0x3f);
          uStack_24 = uStack_24 << (uVar3 & 0x3f);
          uVar13 = (ulonglong)((int)uVar13 << (uVar3 & 0x3f) | uVar1 | uVar8);
          lVar16 = 1 - uVar10;
        }
        if ((uVar4 != 0x100000) && (uVar4 < 0x100000)) {
                    /* Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
          if (((ulonglong)b & 0xfffff00000000) == 0) {
            lVar22 = LZCOUNT(uStack_2c) + 0x20;
          }
          else {
            lVar22 = LZCOUNT((int)uVar17);
          }
          uVar10 = lVar22 + 0x75U & 0x7f;
          uVar1 = (uint)uVar10;
          uVar4 = uStack_2c >> (0x20 - uVar1 & 0x3f);
          uVar8 = uStack_2c << (uVar1 - 0x20 & 0x3f);
          uStack_2c = uStack_2c << (uVar1 & 0x3f);
          uVar17 = (ulonglong)((int)uVar17 << (uVar1 & 0x3f) | uVar4 | uVar8);
          lVar16 = uVar10 + lVar16 + -1;
        }
        goto LAB_000709d8;
      }
      lVar7 = 0;
      if (uVar10 != 0 || ((ulonglong)b & 0x7fffffff00000000) != 0) goto LAB_00070e08;
    }
    lVar7 = 0;
    uVar6 = 0x10000;
  }
  else {
LAB_000709d8:
    uVar18 = uVar17 | 0x100000;
    uVar17 = (uVar17 & 0x1fffff | 0x100000) << 0xb | (ulonglong)(uStack_2c >> 0x15);
    uVar20 = 0x7504f333 - uVar17;
    uVar19 = -(uVar17 * (uVar20 & 0xffffffff) >> 0x20);
                    /* Unresolved local var: u64 plolo@[???]
                       Unresolved local var: u64 philo@[???]
                       Unresolved local var: u64 plohi@[???]
                       Unresolved local var: u64 r0@[???]
                       Unresolved local var: u64 phihi@[???]
                       Unresolved local var: u64 r1@[???] */
    uVar14 = (uVar13 & 0x3fffffff) << 2 | (ulonglong)(uStack_24 >> 0x1e) | 0x400000;
    uVar10 = lVar16 + (uVar9 - uVar12);
    uVar12 = ((uVar19 & 0xffffffff) * (uVar20 & 0xffffffff) >> 0x20 & 0x7fffffff) << 1 |
             ((longlong)(int)uVar19 * (longlong)(int)uVar20 & 0xffffffffU) >> 0x1f;
    uVar9 = -(uVar12 * uVar17 >> 0x20);
    uVar12 = (uVar12 * (uVar9 & 0xffffffff) >> 0x20 & 0x7fffffff) << 1 |
             ((longlong)(int)uVar12 * (longlong)(int)uVar9 & 0xffffffffU) >> 0x1f;
    uVar9 = -(uVar12 * uVar17 >> 0x20);
    uVar19 = ((uVar12 * (uVar9 & 0xffffffff) >> 0x20 & 0x7fffffff) << 1 |
             ((longlong)(int)uVar12 * (longlong)(int)uVar9 & 0xffffffffU) >> 0x1f) - 1;
    uVar9 = (uVar19 & 0xffffffff) * ((ulonglong)uStack_2c & 0x1fffff) * 0x800 >> 0x20;
    uVar12 = (longlong)(int)uVar17 * (longlong)(int)uVar19;
    lVar16 = uVar12 + uVar9;
    uVar13 = -((ulonglong)(lVar16 != 0) +
              (uVar17 * (uVar19 & 0xffffffff) >> 0x20) + (ulonglong)CARRY8(uVar12,uVar9));
    uVar9 = (-lVar16 & 0xffffffffU) * (uVar19 & 0xffffffff) >> 0x20;
    uVar20 = (longlong)(int)uVar13 * (longlong)(int)uVar19;
    uVar12 = uVar20 + uVar9;
    uVar17 = uVar12 - 2;
    lVar16 = ((ulonglong)uStack_24 & 0x3fffffff) * 4;
    uVar21 = ((uVar13 & 0xffffffff) * (uVar19 & 0xffffffff) >> 0x20) +
             (ulonglong)CARRY8(uVar20,uVar9) + -1 + (ulonglong)(1 < uVar12);
    uVar9 = (uVar17 & 0xffffffff) * lVar16 >> 0x20;
    uVar12 = (uVar17 & 0xffffffff) * uVar14 >> 0x20;
    uVar13 = (uVar21 & 0xffffffff) * lVar16 >> 0x20;
    uVar20 = (longlong)(int)uVar21 * (longlong)(int)lVar16;
    uVar19 = (longlong)(int)uVar21 * (longlong)(int)uVar14;
    uVar9 = (ulonglong)CARRY8(uVar9,uVar20) +
            (ulonglong)CARRY8(uVar9 + uVar20,(longlong)(int)uVar17 * (longlong)(int)uVar14);
    uVar20 = uVar12 + uVar19;
    uVar15 = uVar20 + uVar13;
    uVar17 = uVar15 + uVar9;
    uVar9 = ((uVar21 & 0xffffffff) * uVar14 >> 0x20) + (ulonglong)CARRY8(uVar12,uVar19) +
            (ulonglong)CARRY8(uVar20,uVar13) + (ulonglong)CARRY8(uVar15,uVar9);
    if ((uVar9 & 0xffe00000) == 0) {
      uVar12 = (uVar17 & 0xffffffff) * (ulonglong)uStack_2c;
      lVar16 = ((ulonglong)uStack_24 & 0x7ff) << 0x15;
      uVar10 = uVar10 - 1;
    }
    else {
      uVar17 = (uVar9 & 1) << 0x1f | (uVar17 & 0xffffffff) >> 1;
      uVar12 = uVar17 * uStack_2c;
      uVar9 = (uVar9 & 0xffffffff) >> 1;
      lVar16 = ((ulonglong)uStack_24 & 0xfff) << 0x14;
    }
    iVar5 = (int)uVar17;
    uVar13 = -((longlong)iVar5 * (longlong)(int)uStack_2c);
    iVar11 = (int)uVar10;
    if (iVar11 < 0x400) {
      uVar14 = (lVar16 - ((uVar12 >> 0x20) + (longlong)iVar5 * (longlong)(int)uVar18 +
                          (longlong)(int)uVar9 * (longlong)(int)uStack_2c +
                         (ulonglong)((longlong)iVar5 * (longlong)(int)uStack_2c != 0)) & 0x7fffffff)
               << 1 | (uVar13 & 0xffffffff) >> 0x1f;
      uVar12 = (uVar13 & 0x7fffffff) << 1;
      if (iVar11 < -0x3fe) {
                    /* Unresolved local var: u64 roundedQuotient@[???]
                       Unresolved local var: u32 shiftAmount@[???]
                       Unresolved local var: u64 denormQuotient@[???] */
        if ((uVar10 + 0x3ff & 0xffffffff) == 0) {
          bVar2 = uStack_2c <= uVar12;
          if (uVar14 != uVar18) {
            bVar2 = uVar18 <= uVar14;
          }
                    /* Unresolved local var: u64 absResult@[???] */
          uVar12 = (ulonglong)bVar2;
          if (uVar17 + uVar12 == 0 &&
              (uVar9 & 0xfffff) + (ulonglong)CARRY8(uVar17,uVar12) == 0x100000) {
            lVar7 = 0;
            uVar6 = uVar6 | 0x100000;
            goto LAB_00070e08;
          }
        }
        else {
          if ((uVar10 & 0xffffffff) < 0xfffffbcd) {
            uVar6 = 0;
            goto LAB_00070e08;
          }
          uVar12 = (ulonglong)(uStack_2c <= uVar12);
          if (uVar14 != uVar18) {
            uVar12 = (ulonglong)(uVar18 <= uVar14);
          }
        }
        uVar8 = (int)uVar9 + (uint)CARRY8(uVar17,uVar12);
        uVar6 = (ulonglong)
                ((uint)(iVar5 + (int)uVar12) >> (-iVar11 - 0x3feU & 0x3f) |
                 uVar8 << (0x20 - (-iVar11 - 0x3feU) & 0x3f) | uVar8 >> (-iVar11 - 0x41eU & 0x3f));
      }
      else {
        bVar2 = uStack_2c <= uVar12;
        if (uVar14 != uVar18) {
          bVar2 = uVar18 <= uVar14;
        }
                    /* Unresolved local var: u64 absResult@[???] */
        lVar7 = uVar17 + bVar2;
        uVar6 = (uVar10 + 0x3ff & 0xfff) * 0x100000 + (uVar9 & 0xfffff | uVar6) +
                (ulonglong)CARRY8(uVar17,(ulonglong)bVar2);
      }
    }
    else {
      lVar7 = 0;
      uVar6 = uVar6 | 0x7ff00000;
    }
  }
LAB_00070e08:
  return (f64)CONCAT44((int)uVar6,(int)lVar7);
}

