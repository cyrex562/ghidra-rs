
/* WARNING: Removing unreachable block (ram,0x0043ee5c) */
/* WARNING: Removing unreachable block (ram,0x0043eeac) */
/* WARNING: Removing unreachable block (ram,0x0043efac) */
/* WARNING: Removing unreachable block (ram,0x0043f05c) */

undefined1 *
__memcpy_chk(undefined1 *param_1,undefined1 *param_2,ulonglong param_3,ulonglong param_4,
            ulonglong param_5,undefined8 param_6)

{
  undefined1 uVar1;
  undefined1 uVar2;
  undefined1 uVar3;
  undefined1 uVar4;
  undefined1 uVar5;
  undefined1 uVar6;
  undefined1 uVar7;
  code *pcVar8;
  ulonglong uVar9;
  undefined8 in_o7;
  undefined8 uVar10;
  undefined8 uVar11;
  undefined8 uVar12;
  undefined8 uVar13;
  undefined8 uVar14;
  undefined8 uVar15;
  undefined8 uVar16;
  longlong lVar17;
  undefined1 *puVar18;
  ulonglong uVar19;
  ulonglong uVar20;
  ulonglong uVar21;
  undefined1 *puVar22;
  longlong lVar23;
  ulonglong uVar24;
  bool bVar25;
  int in_CWP;
  int iVar26;
  
  bVar25 = true;
  uVar10 = 0;
  uVar11 = 0;
  uVar12 = 0;
  uVar13 = 0;
  uVar14 = 0;
  uVar15 = 0;
  uVar16 = 0;
  iVar26 = in_CWP + 1;
  if (param_4 < param_3) {
    pcVar8 = (code *)sw_trap(5);
    puVar22 = param_1;
    puVar18 = param_2;
    uVar19 = param_3;
    uVar21 = param_4;
    uVar24 = param_5;
    (*pcVar8)();
    if (!bVar25) {
      *(undefined1 **)(iVar26 * 0x80 + 0x8000) = param_1;
      *(undefined1 **)((iVar26 * 0x10 + 1) * 8 + 0x8000) = param_2;
      *(ulonglong *)((iVar26 * 0x10 + 2) * 8 + 0x8000) = param_3;
      *(ulonglong *)((iVar26 * 0x10 + 3) * 8 + 0x8000) = param_4;
      *(ulonglong *)((iVar26 * 0x10 + 4) * 8 + 0x8000) = param_5;
      *(undefined8 *)((iVar26 * 0x10 + 5) * 8 + 0x8000) = param_6;
      *(BADSPACEBASE **)((iVar26 * 0x10 + 6) * 8 + 0x8000) = register0x00000070;
      *(undefined8 *)((iVar26 * 0x10 + 7) * 8 + 0x8000) = in_o7;
      *(undefined8 *)((iVar26 * 0x10 + 8) * 8 + 0x8000) = uVar10;
      *(undefined8 *)((iVar26 * 0x10 + 9) * 8 + 0x8000) = uVar11;
      *(undefined8 *)((iVar26 * 0x10 + 10) * 8 + 0x8000) = uVar12;
      *(undefined8 *)((iVar26 * 0x10 + 0xb) * 8 + 0x8000) = uVar12;
      *(undefined8 *)((iVar26 * 0x10 + 0xc) * 8 + 0x8000) = uVar13;
      *(undefined8 *)((iVar26 * 0x10 + 0xd) * 8 + 0x8000) = uVar14;
      *(undefined8 *)((iVar26 * 0x10 + 0xe) * 8 + 0x8000) = uVar15;
      *(undefined8 *)((iVar26 * 0x10 + 0xf) * 8 + 0x8000) = uVar16;
    }
    if (uVar21 != 0) {
      uVar24 = 0;
      do {
        uVar20 = uVar21;
        if (puVar22[uVar24] == '\0') goto LAB_0043f0a0;
        uVar24 = uVar24 + 1;
      } while (uVar24 != uVar21);
    }
    do {
      pcVar8 = (code *)sw_trap(5);
      (*pcVar8)();
      uVar20 = uVar21;
LAB_0043f0a0:
      if (uVar19 == 0) {
        puVar22[uVar24] = 0;
        return puVar22;
      }
      uVar9 = 0;
      uVar21 = uVar24 - uVar20;
      do {
        if (puVar18[uVar9] == '\0') {
          puVar22[uVar24 + uVar9] = 0;
          return puVar22;
        }
        puVar22[uVar24 + uVar9] = puVar18[uVar9];
        lVar17 = uVar21 + uVar9;
        uVar9 = uVar9 + 1;
      } while ((lVar17 != -1) && (uVar9 < uVar19));
      puVar18 = (undefined1 *)0x0;
    } while ((uVar24 - uVar20) + uVar9 == 0);
    puVar22[uVar24 + uVar9] = 0;
    return puVar22;
  }
  if (param_3 < 0x10) {
    if (3 < param_3) {
      uVar19 = param_3 >> 1 & 4;
      lVar17 = param_3 - 4;
      lVar23 = lVar17 - uVar19;
      uVar1 = param_2[2];
      uVar2 = param_2[1];
      uVar7 = *param_2;
      param_1[3] = param_2[3];
      param_1[2] = uVar1;
      param_1[1] = uVar2;
      *param_1 = uVar7;
      uVar1 = param_2[uVar19 + 3];
      uVar2 = param_2[uVar19 + 2];
      uVar7 = param_2[uVar19 + 1];
      param_1[uVar19] = param_2[uVar19];
      param_1[uVar19 + 3] = uVar1;
      param_1[uVar19 + 2] = uVar2;
      param_1[uVar19 + 1] = uVar7;
      uVar1 = param_2[lVar23 + 3];
      uVar2 = param_2[lVar23 + 2];
      uVar7 = param_2[lVar23 + 1];
      param_1[lVar23] = param_2[lVar23];
      param_1[lVar23 + 3] = uVar1;
      param_1[lVar23 + 2] = uVar2;
      param_1[lVar23 + 1] = uVar7;
      uVar1 = param_2[param_3 - 1];
      uVar2 = param_2[param_3 - 2];
      uVar7 = param_2[param_3 - 3];
      param_1[lVar17] = param_2[lVar17];
      param_1[param_3 - 1] = uVar1;
      param_1[param_3 - 2] = uVar2;
      param_1[param_3 - 3] = uVar7;
      return param_1;
    }
    if (param_3 != 0) {
      uVar1 = param_2[param_3 >> 1];
      uVar2 = param_2[param_3 - 1];
      *param_1 = *param_2;
      param_1[param_3 >> 1] = uVar1;
      param_1[param_3 - 1] = uVar2;
      return param_1;
    }
  }
  else {
    uVar1 = *param_2;
    uVar2 = param_2[1];
    uVar7 = param_2[2];
    uVar3 = param_2[3];
    uVar4 = param_2[6];
    uVar5 = param_2[5];
    uVar6 = param_2[4];
    param_1[7] = param_2[7];
    param_1[6] = uVar4;
    param_1[5] = uVar5;
    param_1[4] = uVar6;
    param_1[3] = uVar3;
    param_1[2] = uVar7;
    param_1[1] = uVar2;
    *param_1 = uVar1;
    lVar17 = 8 - ((ulonglong)param_2 & 7);
    puVar18 = param_1 + lVar17;
    puVar22 = param_2 + lVar17;
    uVar19 = param_3 - lVar17 >> 3;
    do {
      uVar1 = *puVar22;
      uVar2 = puVar22[1];
      uVar7 = puVar22[2];
      uVar3 = puVar22[3];
      uVar4 = puVar22[6];
      uVar5 = puVar22[5];
      uVar6 = puVar22[4];
      puVar18[7] = puVar22[7];
      puVar18[6] = uVar4;
      puVar18[5] = uVar5;
      puVar18[4] = uVar6;
      puVar18[3] = uVar3;
      puVar18[2] = uVar7;
      puVar18[1] = uVar2;
      *puVar18 = uVar1;
      uVar19 = uVar19 - 1;
      puVar22 = puVar22 + 8;
      puVar18 = puVar18 + 8;
    } while (uVar19 != 0);
    uVar1 = param_2[param_3 - 7];
    uVar2 = param_2[param_3 - 6];
    uVar7 = param_2[param_3 - 5];
    uVar3 = param_2[param_3 - 4];
    uVar4 = param_2[param_3 - 1];
    uVar5 = param_2[param_3 - 2];
    uVar6 = param_2[param_3 - 3];
    param_1[param_3 - 8] = param_2[param_3 - 8];
    param_1[param_3 - 1] = uVar4;
    param_1[param_3 - 2] = uVar5;
    param_1[param_3 - 3] = uVar6;
    param_1[param_3 - 4] = uVar3;
    param_1[param_3 - 5] = uVar7;
    param_1[param_3 - 6] = uVar2;
    param_1[param_3 - 7] = uVar1;
  }
  return param_1;
}

