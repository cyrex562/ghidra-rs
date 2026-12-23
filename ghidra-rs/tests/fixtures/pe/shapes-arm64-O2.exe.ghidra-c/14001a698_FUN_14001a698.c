
undefined1  [16]
FUN_14001a698(ulonglong param_1,ulonglong param_2,ulonglong param_3,ulonglong param_4)

{
  int iVar1;
  uint uVar2;
  bool bVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  uint uVar14;
  undefined1 (*pauVar15) [16];
  uint uVar16;
  ulonglong uVar17;
  ulonglong uVar18;
  ulonglong uVar19;
  ulonglong uVar20;
  int iVar21;
  ulonglong uVar22;
  ulonglong uVar23;
  ulonglong uVar24;
  ulonglong uVar25;
  ulonglong uVar26;
  ulonglong uVar27;
  ulonglong uVar28;
  ulonglong local_40;
  ulonglong local_38;
  
  pauVar15 = (undefined1 (*) [16])&local_40;
  uVar14 = (ushort)(param_2 >> 0x30) & 0x7fff;
  uVar16 = (ushort)(param_4 >> 0x30) & 0x7fff;
  uVar22 = param_2 >> 0x20 & 0xffff;
  uVar18 = param_4 & 0xffffffffffff;
  local_38 = (param_4 ^ param_2) & 0x8000000000000000;
  uVar17 = param_2 & 0xffffffffffff;
  if ((uVar14 - 0x7fff < 0xffff8002) || (uVar16 - 0x7fff < 0xffff8002)) {
    uVar20 = param_2 & 0x7fffffffffffffff;
    if (uVar20 < 0x7fff000000000001 &&
        !CARRY8(uVar20 + 0x8000ffffffffffff,(ulonglong)(param_1 != 0))) {
      uVar8 = param_4 & 0x7fffffffffffffff;
      if (uVar8 < 0x7fff000000000001 &&
          !CARRY8(uVar8 + 0x8000ffffffffffff,(ulonglong)(param_3 != 0))) {
        if (param_1 == 0 && uVar20 == 0x7fff000000000000) {
          if (param_3 == 0 && uVar8 == 0) {
LAB_14001a9ac:
            pauVar15 = (undefined1 (*) [16])&DAT_140026908;
            goto LAB_14001a980;
          }
        }
        else {
          if (param_3 != 0 || uVar8 != 0x7fff000000000000) {
            if ((param_1 != 0 || uVar20 != 0) && (param_3 != 0 || uVar8 != 0)) {
              if (uVar20 >> 0x30 == 0) {
                iVar21 = (int)LZCOUNT(uVar17);
                if (uVar17 == 0) {
                  iVar21 = (int)LZCOUNT(param_1) + 0x40;
                }
                uVar20 = param_1 >> 1;
                uVar2 = iVar21 - 0xf;
                uVar22 = uVar17 << ((ulonglong)uVar2 & 0x3f);
                uVar5 = param_1 << ((ulonglong)uVar2 & 0x3f);
                uVar17 = uVar5;
                param_1 = 0;
                if ((uVar2 & 0x40) == 0) {
                  uVar17 = uVar22 | uVar20 >> ((ulonglong)~uVar2 & 0x3f);
                  param_1 = uVar5;
                }
                iVar21 = 1 - (uVar2 & 0xff);
                uVar22 = uVar17 >> 0x20;
              }
              else {
                iVar21 = 0;
              }
              if (uVar8 >> 0x30 == 0) {
                iVar1 = (int)LZCOUNT(uVar18);
                if (uVar18 == 0) {
                  iVar1 = (int)LZCOUNT(param_3) + 0x40;
                }
                uVar8 = param_3 >> 1;
                uVar2 = iVar1 - 0xf;
                uVar20 = uVar18 << ((ulonglong)uVar2 & 0x3f);
                uVar5 = param_3 << ((ulonglong)uVar2 & 0x3f);
                uVar18 = uVar5;
                param_3 = 0;
                if ((uVar2 & 0x40) == 0) {
                  uVar18 = uVar20 | uVar8 >> ((ulonglong)~uVar2 & 0x3f);
                  param_3 = uVar5;
                }
                iVar21 = (iVar21 - (uVar2 & 0xff)) + 1;
              }
              goto LAB_14001a6ec;
            }
            goto LAB_14001a888;
          }
          if (param_1 == 0 && uVar20 == 0) goto LAB_14001a9ac;
        }
LAB_14001a884:
        local_38 = local_38 | 0x7fff000000000000;
LAB_14001a888:
        local_40 = 0;
      }
      else {
        local_38 = param_4 | 0x800000000000;
        local_40 = param_3;
      }
    }
    else {
      local_38 = param_2 | 0x800000000000;
      local_40 = param_1;
    }
  }
  else {
    iVar21 = 0;
LAB_14001a6ec:
    uVar24 = param_3 << 0xf;
    uVar4 = param_3 >> 0x11 & 0xffffffff;
    uVar9 = param_1 >> 0x20;
    uVar22 = uVar22 | 0x10000;
    uVar25 = param_3 >> 0x31;
    uVar7 = uVar18 << 0xf;
    uVar27 = uVar4 * (param_1 & 0xffffffff);
    uVar12 = uVar22 * (uVar24 & 0xffffffff);
    uVar6 = uVar25 | uVar7 & 0xffffffff;
    uVar10 = (uVar24 & 0xffffffff) * uVar9;
    uVar19 = uVar18 >> 0x11 & 0xffffffff | 0x80000000;
    uVar8 = (uVar17 & 0xffffffff) * (uVar24 & 0xffffffff);
    uVar18 = uVar10 + uVar27;
    uVar5 = (uVar17 & 0xffffffff) * uVar4;
    uVar26 = uVar19 * (param_1 & 0xffffffff);
    uVar20 = uVar8 + uVar4 * uVar9;
    uVar11 = uVar6 * uVar22;
    uVar28 = (ulonglong)CARRY8(uVar8,uVar4 * uVar9);
    uVar6 = uVar6 * uVar9;
    uVar8 = uVar12 + uVar5;
    uVar13 = uVar19 * (uVar17 & 0xffffffff);
    uVar12 = (ulonglong)CARRY8(uVar12,uVar5);
    uVar5 = uVar8 + uVar26;
    if (CARRY8(uVar8,uVar26)) {
      uVar12 = uVar12 + 1;
    }
    uVar8 = uVar5 + uVar6;
    uVar17 = (uVar25 | uVar7 & 0xffffffff) * (uVar17 & 0xffffffff);
    if (CARRY8(uVar5,uVar6)) {
      uVar12 = uVar12 + 1;
    }
    uVar6 = uVar11 + uVar13;
    uVar26 = uVar19 * uVar9 + uVar22 * uVar4;
    uVar23 = (uVar25 | uVar7 & 0xffffffff) * (param_1 & 0xffffffff);
    uVar25 = uVar26 + uVar17;
    uVar5 = uVar6 << 0x20;
    uVar7 = uVar25 + uVar5;
    uVar24 = (uVar24 & 0xffffffff) * (param_1 & 0xffffffff);
    uVar17 = uVar19 * uVar22 + (ulonglong)CARRY8(uVar19 * uVar9,uVar22 * uVar4) +
             (ulonglong)CARRY8(uVar26,uVar17) +
             (uVar6 >> 0x20 | (ulonglong)CARRY8(uVar11,uVar13) << 0x20) +
             (ulonglong)CARRY8(uVar25,uVar5);
    uVar25 = uVar18 >> 0x20 | (ulonglong)CARRY8(uVar10,uVar27) << 0x20;
    uVar5 = uVar7 + uVar28 + (ulonglong)CARRY8(uVar20,uVar23);
    uVar22 = uVar8 << 0x20;
    uVar8 = uVar8 >> 0x20 | uVar12 << 0x20;
    if (CARRY8(uVar7,uVar28) || CARRY8(uVar7 + uVar28,(ulonglong)CARRY8(uVar20,uVar23))) {
      uVar17 = uVar17 + 1;
    }
    uVar12 = uVar20 + uVar23 + uVar25;
    uVar7 = (ulonglong)CARRY8(uVar20 + uVar23,uVar25);
    uVar18 = uVar18 << 0x20;
    uVar20 = uVar24 + uVar18;
    uVar25 = uVar12 + uVar22 + (ulonglong)CARRY8(uVar24,uVar18);
    uVar18 = uVar5 + uVar8;
    if (CARRY8(uVar5,uVar8)) {
      uVar17 = uVar17 + 1;
    }
    uVar8 = uVar18 + uVar7 + (ulonglong)CARRY8(uVar12,uVar22);
    if (CARRY8(uVar18,uVar7) || CARRY8(uVar18 + uVar7,(ulonglong)CARRY8(uVar12,uVar22))) {
      uVar17 = uVar17 + 1;
    }
    uVar14 = uVar14 + uVar16 + iVar21 + -0x3fff;
    if ((uVar17 >> 0x30 & 1) == 0) {
      uVar17 = uVar8 >> 0x3f | uVar17 << 1;
      uVar8 = uVar25 >> 0x3f | uVar8 * 2;
      uVar25 = uVar20 >> 0x3f | uVar25 * 2;
      uVar20 = uVar20 * 2;
    }
    else {
      uVar14 = uVar14 + 1;
    }
    if (0x7ffe < (int)uVar14) goto LAB_14001a884;
    uVar16 = uVar14 - 1;
    if ((int)uVar14 < 1) {
      uVar14 = 1 - uVar14;
      uVar18 = (ulonglong)uVar14;
      if (0x7f < uVar14) goto LAB_14001a888;
      uVar9 = (ulonglong)(uVar16 & 0x7f);
      uVar10 = uVar8 >> 1;
      uVar7 = uVar25 >> (uVar18 & 0x3f);
      bVar3 = (uVar14 & 0x40) == 0;
      uVar12 = uVar8 >> (uVar18 & 0x3f);
      uVar4 = uVar17 >> (uVar18 & 0x3f);
      uVar5 = uVar8 << (uVar9 & 0x3f);
      uVar6 = uVar20 << (uVar9 & 0x3f);
      uVar22 = uVar7;
      if (bVar3) {
        uVar22 = (uVar25 << 1) << ((ulonglong)~uVar14 & 0x3f) | uVar20 >> (uVar18 & 0x3f);
      }
      uVar8 = uVar4;
      uVar11 = 0;
      if (bVar3) {
        uVar8 = (uVar17 << 1) << ((ulonglong)~uVar14 & 0x3f) | uVar12;
        uVar11 = uVar7;
      }
      uVar18 = 0;
      if (bVar3) {
        uVar18 = uVar4;
      }
      bVar3 = (uVar16 & 0x40) == 0;
      uVar12 = uVar6;
      uVar7 = 0;
      if (bVar3) {
        uVar12 = uVar25 << (uVar9 & 0x3f) | (uVar20 >> 1) >> ((ulonglong)~uVar16 & 0x3f);
        uVar7 = uVar6;
      }
      uVar25 = uVar5;
      if (bVar3) {
        uVar25 = uVar17 << (uVar9 & 0x3f) | uVar10 >> ((ulonglong)~uVar16 & 0x3f);
      }
      uVar17 = 0;
      if (bVar3) {
        uVar17 = uVar5;
      }
      uVar25 = uVar25 | uVar11;
      uVar20 = uVar17 | uVar22 | (ulonglong)(uVar7 != 0 || uVar12 != 0);
    }
    else {
      uVar18 = uVar17 & 0xffffffffffff | (ulonglong)uVar14 << 0x30;
    }
    uVar22 = (ulonglong)
             (~uVar25 < 0x8000000000000000 &&
             !CARRY8(~uVar25 + 0x8000000000000000,(ulonglong)(uVar20 == 0)));
    uVar17 = uVar8 + uVar22;
    if (CARRY8(uVar8,uVar22)) {
      uVar18 = uVar18 + 1;
    }
    uVar22 = (ulonglong)((uint)(uVar20 == 0 && uVar25 == 0x8000000000000000) & (uint)uVar17);
    if (CARRY8(uVar22,uVar17)) {
      uVar18 = uVar18 + 1;
    }
    local_40 = uVar22 + uVar17;
    local_38 = uVar18 | local_38;
  }
LAB_14001a980:
  return *pauVar15;
}

