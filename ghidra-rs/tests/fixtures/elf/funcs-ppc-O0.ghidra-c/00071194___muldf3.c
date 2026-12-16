
/* WARNING: Removing unreachable block (ram,0x00071560) */
/* WARNING: Removing unreachable block (ram,0x00071638) */
/* WARNING: Removing unreachable block (ram,0x0007164c) */
/* WARNING: Type propagation algorithm not settling */
/* WARNING: Unknown calling convention */

f64 __muldf3(f64 a,f64 b)

{
  bool bVar1;
  longlong lVar2;
  ulonglong uVar3;
  uint uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  uint uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  int iVar12;
  ulonglong uVar13;
  uint uVar14;
  ulonglong uVar15;
  ulonglong uVar16;
  ulonglong uVar17;
  ulonglong uVar18;
  uint uVar19;
  ulonglong uVar20;
  ulonglong uVar21;
  uint uVar22;
  longlong lVar23;
  uint uVar24;
  uint uVar25;
  uint local_28;
  uint uStack_24;
  uint local_20;
  uint uStack_1c;
  
  local_20 = (uint)((ulonglong)a >> 0x20);
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 ZSignificandBits@[???]
                       Unresolved local var: u64 signBit@[???]
                       Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u64 quietBit@[???]
                       Unresolved local var: u64 significandMask@[???]
                       Unresolved local var: u64 absMask@[???]
                       Unresolved local var: u64 qnanRep@[???]
                       Unresolved local var: u64 infRep@[???]
                       Unresolved local var: u64 minNormalRep@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u64 aSignificand@[???]
                       Unresolved local var: u64 productSign@[???]
                       Unresolved local var: u64 bSignificand@[???]
                       Unresolved local var: u32 bExponent@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u16 left_align_shift@[???]
                       Unresolved local var: u64 productHi@[???]
                       Unresolved local var: i32 productExponent@[???]
                       Unresolved local var: u64 productLo@[???]
                       Unresolved local var: u64 result@[???] */
  uVar6 = 0xffffffffffffffff;
  uVar10 = (ulonglong)(local_20 >> 0x14) & 0x7ff;
  local_28 = (uint)((ulonglong)b >> 0x20);
  uStack_1c = SUB84(a,0);
  lVar23 = 0;
  uStack_24 = SUB84(b,0);
  uVar15 = (ulonglong)local_20 & 0xfffff;
  uVar11 = (ulonglong)(local_28 >> 0x14) & 0x7ff;
  uVar5 = (ulonglong)(local_28 ^ local_20) & 0x80000000;
  uVar20 = (ulonglong)local_28 & 0xfffff;
  if (((uVar10 - 0x7ff & 0xffffffff) < 0xfffff802) || ((uVar11 - 0x7ff & 0xffffffff) < 0xfffff802))
  {
                    /* Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u64 bAbs@[???] */
    uVar13 = (ulonglong)a & 0xffffffff;
    uVar25 = local_20 & 0x7fffffff;
    bVar1 = true;
    if (uVar25 < 0x7ff00001) {
      if (uVar25 != 0x7ff00000) goto LAB_00071354;
LAB_000713a4:
      if (uStack_1c == 0) goto LAB_000713b4;
    }
    else {
      bVar1 = false;
      if (uVar25 == 0x7ff00000) goto LAB_000713a4;
LAB_00071354:
      if (bVar1) {
LAB_000713b4:
        bVar1 = true;
        uVar4 = local_28 & 0x7fffffff;
        if (uVar4 < 0x7ff00001) {
          if (uVar4 != 0x7ff00000) goto LAB_000713d0;
LAB_000713f8:
          if (uStack_24 == 0) goto LAB_00071408;
        }
        else {
          bVar1 = false;
          if (uVar4 == 0x7ff00000) goto LAB_000713f8;
LAB_000713d0:
          if (bVar1) {
LAB_00071408:
            uVar8 = (ulonglong)b & 0xffffffff;
            if (uVar13 == 0 && uVar25 == 0x7ff00000) {
              if (uVar8 != 0 || ((ulonglong)b & 0x7fffffff00000000) != 0) {
                uVar6 = 0;
                uVar5 = uVar5 | 0x7ff00000;
                goto LAB_0007159c;
              }
            }
            else {
              if (uVar8 != 0 || uVar4 != 0x7ff00000) {
                if (uVar13 == 0 && ((ulonglong)a & 0x7fffffff00000000) == 0) {
                  uVar5 = 0;
                  goto LAB_0007159c;
                }
                if (uVar8 == 0 && ((ulonglong)b & 0x7fffffff00000000) == 0) {
                  uVar5 = 0;
                  goto LAB_0007159c;
                }
                lVar23 = 0;
                if ((uVar25 != 0x100000) && (uVar25 < 0x100000)) {
                    /* Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
                  if (((ulonglong)a & 0xfffff00000000) == 0) {
                    lVar23 = LZCOUNT(uStack_1c) + 0x20;
                  }
                  else {
                    lVar23 = LZCOUNT((int)uVar15);
                  }
                  uVar6 = lVar23 + 0x75U & 0x7f;
                  uVar14 = (uint)uVar6;
                  uVar9 = uStack_1c >> (0x20 - uVar14 & 0x3f);
                  uVar25 = uStack_1c << (uVar14 - 0x20 & 0x3f);
                  uStack_1c = uStack_1c << (uVar14 & 0x3f);
                  uVar15 = (ulonglong)((int)uVar15 << (uVar14 & 0x3f) | uVar9 | uVar25);
                  lVar23 = 1 - uVar6;
                }
                if ((uVar4 != 0x100000) && (uVar4 < 0x100000)) {
                    /* Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
                  if (((ulonglong)b & 0xfffff00000000) == 0) {
                    lVar2 = LZCOUNT(uStack_24) + 0x20;
                  }
                  else {
                    lVar2 = LZCOUNT((int)uVar20);
                  }
                  uVar6 = lVar2 + 0x75U & 0x7f;
                  uVar9 = (uint)uVar6;
                  uVar4 = uStack_24 >> (0x20 - uVar9 & 0x3f);
                  uVar25 = uStack_24 << (uVar9 - 0x20 & 0x3f);
                  uStack_24 = uStack_24 << (uVar9 & 0x3f);
                  uVar20 = (ulonglong)((int)uVar20 << (uVar9 & 0x3f) | uVar4 | uVar25);
                  lVar23 = (lVar23 - uVar6) + 1;
                }
                goto LAB_00071210;
              }
              if (uVar13 != 0 || ((ulonglong)a & 0x7fffffff00000000) != 0) {
                uVar6 = 0;
                uVar5 = uVar5 | 0x7ff00000;
                goto LAB_0007159c;
              }
            }
            uVar6 = 0;
            uVar5 = 0x10000;
            goto LAB_0007159c;
          }
        }
        uVar5 = (ulonglong)local_28 | 0x80000;
        goto LAB_0007159c;
      }
    }
    uVar5 = (ulonglong)local_20 | 0x80000;
  }
  else {
LAB_00071210:
    lVar2 = ((ulonglong)uStack_24 & 0x1fffff) * 0x800;
                    /* Unresolved local var: u64 plolo@[???]
                       Unresolved local var: u64 plohi@[???]
                       Unresolved local var: u64 r0@[???]
                       Unresolved local var: u64 philo@[???]
                       Unresolved local var: u64 phihi@[???]
                       Unresolved local var: u64 r1@[???] */
    uVar21 = (uVar20 & 0x1fffff) << 0xb | (ulonglong)(uStack_24 >> 0x15) | 0x80000000;
    uVar6 = lVar2 * (ulonglong)uStack_1c >> 0x20;
    uVar15 = uVar15 | 0x100000;
    lVar23 = uVar10 + uVar11 + lVar23;
    uVar11 = uVar21 * uStack_1c >> 0x20;
    uVar13 = (longlong)(int)lVar2 * (longlong)(int)uStack_1c;
    uVar10 = (longlong)(int)uVar21 * (longlong)(int)uStack_1c;
    uVar7 = uVar10 + uVar6;
    uVar20 = uVar15 * lVar2 >> 0x20;
    uVar3 = (longlong)(int)uVar15 * (longlong)(int)lVar2;
    uVar16 = (longlong)(int)uVar21 * (longlong)(int)uVar15;
    uVar10 = (ulonglong)CARRY8(uVar10,uVar6);
    uVar17 = uVar20 + uVar16;
    uVar18 = uVar17 + uVar11;
    uVar8 = uVar7 + uVar3;
    uVar6 = (ulonglong)CARRY8(uVar7,uVar3);
    uVar3 = uVar18 + uVar10 + (ulonglong)CARRY8(uVar7,uVar3);
    uVar10 = (uVar21 * uVar15 >> 0x20) + (ulonglong)CARRY8(uVar20,uVar16) +
             (ulonglong)CARRY8(uVar17,uVar11) +
             (ulonglong)(CARRY8(uVar10,uVar6) || CARRY8(uVar18,uVar10 + uVar6));
    uVar11 = lVar23 - 0x3ff;
    if ((uVar10 & 0x100000) == 0) {
      uVar15 = (uVar3 & 0x7fffffff) << 1 | (uVar8 & 0xffffffff) >> 0x1f;
      uVar10 = (uVar10 & 0x7fffffff) << 1 | (uVar3 & 0xffffffff) >> 0x1f;
      uVar8 = (uVar8 & 0x7fffffff) << 1 | (uVar13 & 0xffffffff) >> 0x1f;
      uVar13 = (uVar13 & 0x7fffffff) << 1;
      iVar12 = (int)uVar11;
    }
    else {
      uVar11 = lVar23 - 0x3fe;
      iVar12 = (int)uVar11;
      uVar15 = uVar3;
    }
    if (iVar12 < 0x7ff) {
      if ((int)uVar11 < 1) {
                    /* Unresolved local var: u32 shift@[???]
                       Unresolved local var: bool sticky@[???] */
        uVar6 = -uVar11 + 1;
        if (0x3f < (uVar6 & 0xffffffff)) {
          uVar5 = 0;
          goto LAB_0007159c;
        }
        uVar25 = (uint)uVar6;
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: bool inexact@[???] */
        uVar24 = (int)-uVar11 - 0x1f;
        uVar19 = (uint)uVar15;
        uVar4 = (int)uVar11 - 1U & 0x3f;
        uVar9 = (uint)uVar8;
        uVar22 = (uint)uVar10;
        uVar14 = (uint)uVar13;
        uVar15 = (ulonglong)
                 (uVar19 >> (uVar25 & 0x3f) | uVar22 << (0x20 - uVar25 & 0x3f) |
                 uVar22 >> (uVar24 & 0x3f));
        uVar10 = (ulonglong)(uVar22 >> (uVar25 & 0x3f));
        uVar8 = (ulonglong)
                (uVar22 << uVar4 | uVar19 >> (0x20 - uVar4 & 0x3f) | uVar19 << (uVar4 - 0x20 & 0x3f)
                | uVar9 >> (uVar25 & 0x3f));
        uVar13 = (ulonglong)
                 (uVar19 << uVar4 |
                 uVar14 >> (uVar25 & 0x3f) | uVar9 << (0x20 - uVar25 & 0x3f) |
                 uVar9 >> (uVar24 & 0x3f)) |
                 (ulonglong)
                 (uVar14 << uVar4 != 0 ||
                 ((uVar9 << uVar4 != 0 || uVar14 >> (0x20 - uVar4 & 0x3f) != 0) ||
                 uVar14 << (uVar4 - 0x20 & 0x3f) != 0));
        uVar6 = uVar8;
      }
      else {
        uVar10 = (uVar11 & 0xfff) << 0x14 | uVar10 & 0xfffff;
        uVar6 = uVar8 & 0xffffffff;
      }
      bVar1 = uVar13 != 0;
      if (((uVar8 ^ 0x80000000) & 0xffffffff) != 0) {
        bVar1 = 0x80000000 < uVar6;
      }
      uVar6 = uVar15 + bVar1;
      uVar6 = uVar10 + CARRY8(uVar15,(ulonglong)bVar1) +
              (ulonglong)CARRY8(((int)uVar13 == 0 && (int)(uVar8 ^ 0x80000000) == 0) & uVar6,uVar6);
      uVar5 = uVar6 | uVar5;
    }
    else {
      uVar6 = 0;
      uVar5 = uVar5 | 0x7ff00000;
    }
  }
LAB_0007159c:
  return (f64)CONCAT44((int)uVar5,(int)uVar6);
}

