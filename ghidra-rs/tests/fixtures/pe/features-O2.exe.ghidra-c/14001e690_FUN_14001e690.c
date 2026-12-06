
ulonglong FUN_14001e690(ulonglong *param_1,ulonglong *param_2)

{
  longlong lVar1;
  byte bVar2;
  int iVar3;
  int iVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  longlong lVar14;
  ulonglong uVar15;
  ulonglong uVar16;
  ulonglong uVar17;
  ulonglong uVar18;
  ulonglong uVar19;
  ulonglong uVar20;
  ulonglong uVar21;
  ulonglong uVar22;
  ulonglong uVar23;
  uint uVar24;
  ulonglong uVar25;
  uint uVar26;
  ulonglong uVar27;
  ulonglong uVar28;
  ulonglong uVar29;
  ulonglong uVar30;
  ulonglong uVar31;
  ulonglong local_50;
  
  local_50 = *param_1;
  uVar29 = param_1[1];
  uVar5 = *param_2;
  uVar17 = param_2[1];
  uVar24 = (ushort)(uVar29 >> 0x30) & 0x7fff;
  uVar26 = (ushort)(uVar17 >> 0x30) & 0x7fff;
  uVar28 = uVar29 & 0xffffffffffff;
  uVar22 = uVar17 & 0xffffffffffff;
  uVar27 = uVar28 >> 0x20;
  if ((uVar24 - 0x7fff < 0xffff8002) || (uVar26 - 0x7fff < 0xffff8002)) {
    uVar29 = uVar29 & 0x7fffffffffffffff;
    if (0x7ffeffffffffffff < uVar29 && (ulonglong)(local_50 == 0) <= uVar29 + 0x8001000000000000) {
      return local_50;
    }
    uVar17 = uVar17 & 0x7fffffffffffffff;
    if (0x7ffeffffffffffff < uVar17 && (ulonglong)(uVar5 == 0) <= uVar17 + 0x8001000000000000) {
      return uVar5;
    }
    if (uVar29 == 0x7fff000000000000 && local_50 == 0) {
      if (uVar5 != 0 || uVar17 != 0) {
        return 0;
      }
    }
    else {
      if (uVar17 != 0x7fff000000000000 || uVar5 != 0) {
        if (local_50 == 0 && uVar29 == 0) {
          return 0;
        }
        if (uVar5 == 0 && uVar17 == 0) {
          return 0;
        }
        iVar3 = 0;
        if (uVar29 >> 0x30 == 0) {
          lVar14 = 0x3f;
          if (uVar28 != 0) {
            for (; uVar28 >> lVar14 == 0; lVar14 = lVar14 + -1) {
            }
          }
          lVar1 = 0x3f;
          if (local_50 != 0) {
            for (; local_50 >> lVar1 == 0; lVar1 = lVar1 + -1) {
            }
          }
          bVar2 = ((byte)lVar1 ^ 0x3f) + 0x40;
          if (uVar28 != 0) {
            bVar2 = (byte)lVar14 ^ 0x3f;
          }
          bVar2 = bVar2 - 0xf;
          uVar29 = local_50 >> 0x40 - (bVar2 & 0x3f);
          uVar27 = local_50 << (bVar2 & 0x3f);
          local_50 = uVar27;
          uVar28 = uVar28 << (bVar2 & 0x3f) | uVar29;
          if ((bVar2 & 0x40) != 0) {
            local_50 = 0;
            uVar28 = uVar27;
          }
          iVar3 = 1 - (uint)bVar2;
          uVar27 = uVar28 >> 0x20;
        }
        if (uVar17 >> 0x30 == 0) {
          lVar14 = 0x3f;
          if (uVar22 != 0) {
            for (; uVar22 >> lVar14 == 0; lVar14 = lVar14 + -1) {
            }
          }
          lVar1 = 0x3f;
          if (uVar5 != 0) {
            for (; uVar5 >> lVar1 == 0; lVar1 = lVar1 + -1) {
            }
          }
          bVar2 = ((byte)lVar1 ^ 0x3f) + 0x40;
          if (uVar22 != 0) {
            bVar2 = (byte)lVar14 ^ 0x3f;
          }
          bVar2 = bVar2 - 0xf;
          uVar29 = uVar5 >> 0x40 - (bVar2 & 0x3f);
          uVar17 = uVar5 << (bVar2 & 0x3f);
          uVar5 = uVar17;
          uVar22 = uVar22 << (bVar2 & 0x3f) | uVar29;
          if ((bVar2 & 0x40) != 0) {
            uVar5 = 0;
            uVar22 = uVar17;
          }
          iVar3 = (iVar3 - (uint)bVar2) + 1;
        }
        goto LAB_14001e75d;
      }
      if (local_50 != 0 || uVar29 != 0) {
        return 0;
      }
    }
    uVar29 = 0;
  }
  else {
    iVar3 = 0;
LAB_14001e75d:
    uVar27 = uVar27 | 0x10000;
    uVar23 = (ulonglong)((uint)(uVar22 >> 0x11) | 0x80000000);
    uVar25 = (ulonglong)((uint)(uVar22 << 0xf) | (uint)(uVar5 >> 0x31));
    uVar10 = (uVar5 & 0x1ffffffffffff) >> 0x11;
    lVar14 = (uVar5 & 0x1ffff) * 0x8000;
    uVar28 = uVar28 & 0xffffffff;
    uVar8 = local_50 >> 0x20;
    local_50 = local_50 & 0xffffffff;
    uVar11 = uVar10 * local_50 + uVar8 * lVar14;
    uVar29 = uVar10 * uVar8 + uVar28 * lVar14;
    uVar9 = (ulonglong)CARRY8(uVar10 * uVar8,uVar28 * lVar14);
    uVar22 = uVar28 * uVar10 + uVar27 * lVar14;
    uVar6 = uVar22 + uVar23 * local_50;
    uVar7 = uVar6 + uVar25 * uVar8;
    uVar15 = uVar23 * uVar28 + uVar25 * uVar27;
    uVar5 = (ulonglong)CARRY8(uVar10 * local_50,uVar8 * lVar14) << 0x20 | uVar11 >> 0x20;
    uVar11 = uVar11 << 0x20;
    uVar16 = uVar15 << 0x20;
    uVar18 = uVar23 * uVar8 + uVar27 * uVar10;
    uVar19 = uVar18 + uVar25 * uVar28;
    uVar20 = uVar19 + uVar16;
    uVar30 = uVar29 + uVar25 * local_50;
    uVar29 = (ulonglong)CARRY8(uVar29,uVar25 * local_50);
    uVar17 = uVar20 + uVar9;
    uVar21 = uVar17 + uVar29;
    uVar31 = uVar30 + uVar5;
    uVar30 = (ulonglong)CARRY8(uVar30,uVar5);
    uVar12 = (ulonglong)CARRY8(uVar28 * uVar10,uVar27 * lVar14) +
             (ulonglong)CARRY8(uVar22,uVar23 * local_50) + (ulonglong)CARRY8(uVar6,uVar25 * uVar8)
             << 0x20 | uVar7 >> 0x20;
    uVar7 = uVar7 << 0x20;
    uVar6 = uVar11 + lVar14 * local_50;
    uVar11 = uVar31 + uVar7 + (ulonglong)CARRY8(uVar11,lVar14 * local_50);
    uVar13 = uVar12 + uVar21;
    uVar5 = (ulonglong)CARRY8(uVar7,uVar31);
    uVar22 = uVar13 + uVar30;
    uVar7 = uVar22 + uVar5;
    uVar29 = (ulonglong)CARRY8(uVar23 * uVar8,uVar27 * uVar10) + uVar23 * uVar27 +
             (ulonglong)CARRY8(uVar18,uVar25 * uVar28) +
             ((ulonglong)CARRY8(uVar23 * uVar28,uVar25 * uVar27) << 0x20 | uVar15 >> 0x20) +
             (ulonglong)CARRY8(uVar19,uVar16) +
             (ulonglong)(CARRY8(uVar20,uVar9) || CARRY8(uVar17,uVar29)) +
             (ulonglong)CARRY8(uVar12,uVar21) +
             (ulonglong)(CARRY8(uVar13,uVar30) || CARRY8(uVar22,uVar5));
    iVar3 = uVar24 + uVar26 + iVar3;
    iVar4 = iVar3 + -0x3fff;
    if ((uVar29 >> 0x30 & 1) == 0) {
      uVar29 = uVar29 * 2 | uVar7 >> 0x3f;
      uVar7 = uVar7 * 2 | uVar11 >> 0x3f;
      uVar11 = uVar11 * 2 | uVar6 >> 0x3f;
      uVar6 = uVar6 * 2;
    }
    else {
      iVar4 = iVar3 + -0x3ffe;
    }
    if (iVar4 < 0x7fff) {
      if (iVar4 < 1) {
        uVar24 = 1 - iVar4;
        if (0x7f < uVar24) {
          return 0;
        }
        bVar2 = (char)iVar4 - 1;
        uVar17 = uVar6 << (bVar2 & 0x3f);
        uVar5 = uVar17;
        if ((bVar2 & 0x40) != 0) {
          uVar5 = 0;
        }
        uVar28 = uVar11 << (bVar2 & 0x3f) | uVar6 >> 0x40 - (bVar2 & 0x3f);
        if ((bVar2 & 0x40) != 0) {
          uVar28 = uVar17;
        }
        uVar22 = uVar7 << (bVar2 & 0x3f);
        uVar17 = uVar22;
        if ((bVar2 & 0x40) != 0) {
          uVar17 = 0;
        }
        uVar27 = uVar29 << (bVar2 & 0x3f) | uVar7 >> 0x40 - (bVar2 & 0x3f);
        if ((bVar2 & 0x40) != 0) {
          uVar27 = uVar22;
        }
        bVar2 = (byte)uVar24;
        uVar7 = uVar7 >> (bVar2 & 0x3f) | uVar29 << 0x40 - (bVar2 & 0x3f);
        if ((uVar24 & 0x40) != 0) {
          uVar7 = uVar29 >> (bVar2 & 0x3f);
        }
        uVar22 = uVar11 >> (bVar2 & 0x3f);
        uVar29 = 0;
        if ((uVar24 & 0x40) == 0) {
          uVar29 = uVar22;
        }
        uVar6 = uVar6 >> (bVar2 & 0x3f) | uVar11 << 0x40 - (bVar2 & 0x3f);
        if ((uVar24 & 0x40) != 0) {
          uVar6 = uVar22;
        }
        uVar11 = uVar29 | uVar27;
        uVar6 = (uVar28 != 0 || uVar5 != 0) | uVar6 | uVar17;
      }
      lVar14 = uVar7 + (0x8000000000000000 < uVar11 ||
                       0x8000000000000000 - uVar11 < (ulonglong)(uVar6 != 0));
      uVar29 = (ulonglong)((uint)(uVar11 == 0x8000000000000000 && uVar6 == 0) & (uint)lVar14) +
               lVar14;
    }
    else {
      uVar29 = 0;
    }
  }
  return uVar29;
}

