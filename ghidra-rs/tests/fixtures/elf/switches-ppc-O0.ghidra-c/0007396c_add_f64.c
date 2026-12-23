
/* WARNING: Type propagation algorithm not settling */
/* WARNING: Unknown calling convention */

f64 add_f64(f64 a,f64 b)

{
  bool bVar1;
  bool bVar2;
  ulonglong uVar3;
  uint uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  uint uVar7;
  ulonglong uVar8;
  int iVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  uint uVar12;
  uint uVar13;
  ulonglong uVar14;
  uint uVar15;
  longlong lVar16;
  uint local_18;
  int iStack_14;
  uint local_10;
  int iStack_c;
  
  local_10 = (uint)((ulonglong)a >> 0x20);
  uVar5 = (ulonglong)local_10;
  iStack_c = SUB84(a,0);
  uVar8 = (ulonglong)a & 0xffffffff;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u64 signBit@[???]
                       Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u64 quietBit@[???]
                       Unresolved local var: u64 significandMask@[???]
                       Unresolved local var: u64 absMask@[???]
                       Unresolved local var: u64 qnanRep@[???]
                       Unresolved local var: u64 aRep@[???]
                       Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u64 bAbs@[???]
                       Unresolved local var: u64 infRep@[???]
                       Unresolved local var: u64 bRep@[???]
                       Unresolved local var: u64 aSignificand@[???]
                       Unresolved local var: u64 bSignificand@[???]
                       Unresolved local var: i32 aExponent@[???]
                       Unresolved local var: i32 bExponent@[???]
                       Unresolved local var: u64 resultSign@[???]
                       Unresolved local var: u32 align@[???]
                       Unresolved local var: u64 roundGuardSticky@[???]
                       Unresolved local var: u64 result@[???] */
  uVar10 = (ulonglong)local_10 & 0x7fffffff;
  bVar1 = (uVar10 - 0x7ff00000 & 0xffffffff) >> 0x14 < 0x801;
  local_18 = (uint)((ulonglong)b >> 0x20);
  uVar6 = (ulonglong)local_18;
  iStack_14 = SUB84(b,0);
  uVar3 = (ulonglong)b & 0xffffffff;
  if (((ulonglong)a & 0x7fffffff00000000) == 0) {
    bVar1 = iStack_c == 0;
  }
  uVar11 = (ulonglong)local_18 & 0x7fffffff;
  if (bVar1) {
LAB_00073a74:
    bVar1 = true;
    if (uVar10 < 0x7ff00001) {
      if (uVar10 != 0x7ff00000) goto LAB_00073a90;
LAB_00073b34:
      if (iStack_c == 0) goto LAB_00073b40;
    }
    else {
      bVar1 = false;
      if (uVar10 == 0x7ff00000) goto LAB_00073b34;
LAB_00073a90:
      if (bVar1) {
LAB_00073b40:
        bVar1 = true;
        if (uVar11 < 0x7ff00001) {
          if (uVar11 != 0x7ff00000) goto LAB_00073b50;
LAB_00073b80:
          if (iStack_14 != 0) goto LAB_00073b58;
        }
        else {
          bVar1 = false;
          if (uVar11 == 0x7ff00000) goto LAB_00073b80;
LAB_00073b50:
          if (!bVar1) {
LAB_00073b58:
            return (f64)(CONCAT44(local_18,local_10) | 0x8000000000000);
          }
        }
        if (uVar8 == 0 && uVar10 == 0x7ff00000) {
          uVar6 = ((ulonglong)b ^ (ulonglong)a) >> 0x20 ^ 0x80000000;
          uVar3 = ((ulonglong)b ^ (ulonglong)a) & 0xffffffff | uVar6;
          if (uVar3 == 0) {
            uVar3 = 0x10000;
          }
          return (f64)CONCAT44((int)uVar3,(int)uVar6);
        }
        if (uVar3 == 0 && uVar11 == 0x7ff00000) goto LAB_00073aa8;
        if (uVar8 == 0 && ((ulonglong)a & 0x7fffffff00000000) == 0) {
          if (uVar3 == 0 && ((ulonglong)b & 0x7fffffff00000000) == 0) {
            return (f64)CONCAT44((int)((ulonglong)a & (ulonglong)b),
                                 (int)(((ulonglong)a & (ulonglong)b) >> 0x20));
          }
          goto LAB_00073aa8;
        }
        if (uVar3 == 0 && ((ulonglong)b & 0x7fffffff00000000) == 0) goto LAB_00073aa8;
        goto LAB_00073a18;
      }
    }
    uVar3 = uVar5 | 0x80000;
LAB_00073aa8:
    return (f64)CONCAT44((int)uVar3,local_10);
  }
  uVar14 = uVar11 - 0x7ff00000 & 0xffffffff;
  bVar1 = true;
  bVar2 = true;
  if (uVar14 < 0x80100000) {
    if (uVar3 == 0) goto LAB_000739e8;
LAB_00073a04:
    bVar1 = false;
    if (uVar14 != 0x80100000) goto LAB_00073a0c;
LAB_000739ec:
    if (bVar1) goto LAB_00073a74;
  }
  else {
    bVar2 = false;
    if (uVar3 != 0) goto LAB_00073a04;
LAB_000739e8:
    if (uVar14 == 0x80100000) goto LAB_000739ec;
LAB_00073a0c:
    if (bVar2) goto LAB_00073a74;
  }
LAB_00073a18:
  bVar1 = true;
  bVar2 = true;
  if (uVar10 < uVar11) {
    if (((ulonglong)a & 0xffffffff) < uVar3) goto LAB_00073a30;
LAB_00073ac4:
    bVar1 = false;
    if (uVar11 != uVar10) goto LAB_00073acc;
LAB_00073a34:
    if (bVar1) goto LAB_00073a54;
LAB_00073afc:
    uVar12 = local_10 >> 0x14;
    uVar10 = (ulonglong)(local_18 >> 0x14) & 0x7ff;
    uVar14 = (ulonglong)local_10 & 0xfffff;
    uVar11 = uVar8;
    uVar7 = local_10;
    b = a;
    if ((uVar12 & 0x7ff) == 0) goto LAB_00073b10;
LAB_00073a64:
    uVar5 = (ulonglong)uVar12 & 0x7ff;
    uVar12 = (uint)uVar3;
  }
  else {
    bVar2 = false;
    if (uVar3 <= ((ulonglong)a & 0xffffffff)) goto LAB_00073ac4;
LAB_00073a30:
    if (uVar11 == uVar10) goto LAB_00073a34;
LAB_00073acc:
    if (!bVar2) goto LAB_00073afc;
LAB_00073a54:
    uVar12 = local_18 >> 0x14;
    uVar10 = (ulonglong)(local_10 >> 0x14) & 0x7ff;
    uVar14 = (ulonglong)local_18 & 0xfffff;
    uVar11 = uVar3;
    uVar3 = uVar8;
    uVar6 = uVar5;
    uVar7 = local_18;
    if ((uVar12 & 0x7ff) != 0) goto LAB_00073a64;
LAB_00073b10:
    uVar7 = (uint)((ulonglong)b >> 0x20);
    uVar4 = SUB84(b,0);
    uVar12 = (uint)uVar3;
                    /* Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
    if (uVar14 == 0) {
      lVar16 = LZCOUNT(uVar4) + 0x20;
    }
    else {
      lVar16 = LZCOUNT((int)uVar14);
    }
    uVar5 = lVar16 + 0x75U & 0x7f;
    uVar13 = (uint)uVar5;
    uVar11 = (ulonglong)(uVar4 << (uVar13 & 0x3f));
    uVar14 = (ulonglong)
             ((int)uVar14 << (uVar13 & 0x3f) | uVar4 >> (0x20 - uVar13 & 0x3f) |
             uVar4 << (uVar13 - 0x20 & 0x3f));
    uVar5 = 1 - uVar5;
  }
  uVar6 = uVar6 & 0xfffff;
  if (uVar10 == 0) {
                    /* Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
    if (uVar6 == 0) {
      lVar16 = LZCOUNT(uVar12) + 0x20;
    }
    else {
      lVar16 = LZCOUNT((int)uVar6);
    }
    uVar10 = lVar16 + 0x75U & 0x7f;
    uVar4 = (uint)uVar10;
    uVar3 = (ulonglong)(uVar12 << (uVar4 & 0x3f));
    uVar6 = (ulonglong)
            ((int)uVar6 << (uVar4 & 0x3f) | uVar12 >> (0x20 - uVar4 & 0x3f) |
            uVar12 << (uVar4 - 0x20 & 0x3f));
    uVar10 = 1 - uVar10;
  }
  uVar8 = (uVar3 & 0x1fffffff) << 3;
  uVar3 = (uVar6 & 0x1fffffff) << 3 | uVar3 >> 0x1d | 0x800000;
  if ((uVar5 & 0xffffffff) != (uVar10 & 0xffffffff)) {
    if ((uVar5 - uVar10 & 0xffffffff) < 0x40) {
      uVar4 = (uint)(uVar5 - uVar10);
                    /* Unresolved local var: u64 sticky@[???] */
      uVar12 = -uVar4 & 0x3f;
      uVar13 = (uint)uVar3;
      uVar15 = (uint)uVar8;
      uVar3 = (ulonglong)(uVar13 >> (uVar4 & 0x3f));
      uVar8 = (ulonglong)
              (uVar15 >> (uVar4 & 0x3f) | uVar13 << (0x20 - uVar4 & 0x3f) |
              uVar13 >> (uVar4 - 0x20 & 0x3f)) |
              (ulonglong)
              (uVar15 << uVar12 != 0 ||
              ((uVar13 << uVar12 != 0 || uVar15 >> (0x20 - uVar12 & 0x3f) != 0) ||
              uVar15 << (uVar12 - 0x20 & 0x3f) != 0));
    }
    else {
      uVar8 = 1;
      uVar3 = 0;
    }
  }
  uVar12 = uVar7 & 0x80000000;
  uVar10 = (uVar11 & 0x1fffffff) * 8;
  uVar6 = (uVar14 & 0x1fffffff) << 3 | uVar11 >> 0x1d | 0x800000;
  if ((int)(local_18 ^ local_10) < 0) {
    uVar14 = uVar10 - uVar8;
    uVar11 = uVar6 - (uVar3 + (uVar10 < uVar8));
    if (uVar10 == uVar8 && uVar6 == uVar3) {
      return (f64)CONCAT44(0x10000,uVar12);
    }
    if ((uVar11 & 0xff800000) == 0) {
                    /* Unresolved local var: i32 shift@[???] */
      uVar7 = (uint)uVar14;
      if ((uVar11 & 0xffffffff) == 0) {
        lVar16 = LZCOUNT(uVar7) + 0x20;
      }
      else {
        lVar16 = LZCOUNT((int)uVar11);
      }
      uVar4 = (uint)(lVar16 + -8);
      uVar14 = (ulonglong)(uVar7 << (uVar4 & 0x3f));
      uVar11 = (ulonglong)
               ((int)uVar11 << (uVar4 & 0x3f) | uVar7 >> (0x28U - (int)lVar16 & 0x3f) |
               uVar7 << ((int)lVar16 - 0x28U & 0x3f));
      uVar5 = uVar5 - (lVar16 + -8);
      goto LAB_00073de8;
    }
  }
  else {
    uVar14 = uVar8 + uVar10;
    uVar11 = uVar3 + uVar6 + (ulonglong)CARRY8(uVar8,uVar10);
    if ((uVar11 & 0x1000000) != 0) {
                    /* Unresolved local var: u64 sticky@[???] */
      uVar3 = uVar11 & 1;
      uVar11 = (uVar11 & 0xffffffff) >> 1;
      uVar14 = uVar3 << 0x1f | (uVar14 & 0xffffffff) >> 1 | uVar8 & 1;
      uVar5 = uVar5 + 1;
    }
  }
  if (0x7fe < (int)uVar5) {
    return (f64)(CONCAT44(uVar7,uVar7) & 0x8000000080000000 | 0x7ff0000000000000);
  }
LAB_00073de8:
  iVar9 = (int)uVar5;
  if (iVar9 < 1) {
    uVar7 = 4 - iVar9;
    uVar4 = (uint)uVar11;
    return (f64)CONCAT44((uint)uVar14 >> (uVar7 & 0x3f) | uVar4 << (0x20 - uVar7 & 0x3f) |
                         uVar4 >> (-iVar9 - 0x1cU & 0x3f),uVar4 >> (uVar7 & 0x3f) | uVar12);
  }
  uVar6 = (uVar11 & 7) << 0x1d | (uVar14 & 0xffffffff) >> 3;
  uVar10 = (ulonglong)(4 < (uVar14 & 7));
  uVar8 = uVar6 + uVar10;
  uVar3 = (int)(uVar14 & 7) == 4 & uVar8;
  return (f64)CONCAT44(((uint)((uVar11 & 0xffffffff) >> 3) & 0xfffff |
                        (uint)((uVar5 & 0xffffffff) << 0x14) | uVar12) + (uint)CARRY8(uVar6,uVar10)
                       + (uint)CARRY8(uVar3,uVar8),(int)uVar3 + (int)uVar8);
}

