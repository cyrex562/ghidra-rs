
/* WARNING: Removing unreachable block (ram,0x0023bfa0) */
/* WARNING: Removing unreachable block (ram,0x0023bfb0) */

undefined1 *
__memmove_chk(undefined1 *param_1,undefined1 *param_2,ulonglong param_3,ulonglong param_4,
             ulonglong param_5,undefined8 param_6)

{
  undefined1 uVar1;
  undefined1 uVar2;
  undefined1 uVar3;
  undefined1 uVar4;
  undefined1 uVar5;
  undefined1 uVar6;
  code *pcVar7;
  undefined1 *puVar8;
  undefined1 *puVar9;
  undefined1 *puVar10;
  undefined1 *puVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  undefined8 uVar15;
  undefined8 in_o7;
  undefined8 uVar16;
  undefined8 uVar17;
  undefined8 uVar18;
  undefined8 uVar19;
  undefined8 uVar20;
  undefined8 uVar21;
  undefined8 uVar22;
  undefined8 uVar23;
  longlong lVar24;
  ulonglong uVar25;
  ulonglong uVar26;
  undefined1 *puVar27;
  longlong lVar28;
  ulonglong uVar29;
  undefined1 uVar30;
  int in_CWP;
  int iVar31;
  
  puVar8 = (undefined1 *)((longlong)register0x00000070 + -0x80);
  uVar30 = true;
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  uVar22 = 0;
  uVar23 = 0;
  iVar31 = in_CWP + 1;
  if (param_3 <= param_4) {
    puVar8 = memmove(param_1,param_2,(size_t)param_3);
    return puVar8;
  }
  pcVar7 = (code *)sw_trap(5);
  puVar9 = param_1;
  puVar11 = param_2;
  uVar12 = param_3;
  uVar25 = param_4;
  uVar14 = param_5;
  uVar15 = param_6;
  uVar16 = in_o7;
  (*pcVar7)();
  if (!(bool)uVar30) {
    *(undefined1 **)(iVar31 * 0x80 + 0x8000) = param_1;
    *(undefined1 **)((iVar31 * 0x10 + 1) * 8 + 0x8000) = param_2;
    *(ulonglong *)((iVar31 * 0x10 + 2) * 8 + 0x8000) = param_3;
    *(ulonglong *)((iVar31 * 0x10 + 3) * 8 + 0x8000) = param_4;
    *(ulonglong *)((iVar31 * 0x10 + 4) * 8 + 0x8000) = param_5;
    *(undefined8 *)((iVar31 * 0x10 + 5) * 8 + 0x8000) = param_6;
    *(BADSPACEBASE **)((iVar31 * 0x10 + 6) * 8 + 0x8000) = register0x00000070;
    *(undefined8 *)((iVar31 * 0x10 + 7) * 8 + 0x8000) = in_o7;
    *(undefined8 *)((iVar31 * 0x10 + 8) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar31 * 0x10 + 9) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar31 * 0x10 + 10) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar31 * 0x10 + 0xb) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar31 * 0x10 + 0xc) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar31 * 0x10 + 0xd) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar31 * 0x10 + 0xe) * 8 + 0x8000) = uVar22;
    *(undefined8 *)((iVar31 * 0x10 + 0xf) * 8 + 0x8000) = uVar23;
  }
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  uVar22 = 0;
  uVar23 = 0;
  iVar31 = iVar31 + 1;
  if (uVar25 < uVar12) {
    pcVar7 = (code *)sw_trap(5);
    puVar10 = puVar9;
    puVar27 = puVar11;
    uVar13 = uVar12;
    uVar26 = uVar25;
    uVar29 = uVar14;
    (*pcVar7)();
    if (!(bool)uVar30) {
      *(undefined1 **)(iVar31 * 0x80 + 0x8000) = puVar9;
      *(undefined1 **)((iVar31 * 0x10 + 1) * 8 + 0x8000) = puVar11;
      *(ulonglong *)((iVar31 * 0x10 + 2) * 8 + 0x8000) = uVar12;
      *(ulonglong *)((iVar31 * 0x10 + 3) * 8 + 0x8000) = uVar25;
      *(ulonglong *)((iVar31 * 0x10 + 4) * 8 + 0x8000) = uVar14;
      *(undefined8 *)((iVar31 * 0x10 + 5) * 8 + 0x8000) = uVar15;
      *(undefined1 **)((iVar31 * 0x10 + 6) * 8 + 0x8000) = puVar8;
      *(undefined8 *)((iVar31 * 0x10 + 7) * 8 + 0x8000) = uVar16;
      *(undefined8 *)((iVar31 * 0x10 + 8) * 8 + 0x8000) = uVar17;
      *(undefined8 *)((iVar31 * 0x10 + 9) * 8 + 0x8000) = uVar18;
      *(undefined8 *)((iVar31 * 0x10 + 10) * 8 + 0x8000) = uVar19;
      *(undefined8 *)((iVar31 * 0x10 + 0xb) * 8 + 0x8000) = uVar19;
      *(undefined8 *)((iVar31 * 0x10 + 0xc) * 8 + 0x8000) = uVar20;
      *(undefined8 *)((iVar31 * 0x10 + 0xd) * 8 + 0x8000) = uVar21;
      *(undefined8 *)((iVar31 * 0x10 + 0xe) * 8 + 0x8000) = uVar22;
      *(undefined8 *)((iVar31 * 0x10 + 0xf) * 8 + 0x8000) = uVar23;
    }
    if (uVar26 != 0) {
      uVar29 = 0;
      do {
        uVar12 = uVar26;
        if (puVar10[uVar29] == '\0') goto LAB_0023c200;
        uVar29 = uVar29 + 1;
      } while (uVar29 != uVar26);
    }
    do {
      pcVar7 = (code *)sw_trap(5);
      (*pcVar7)();
      uVar12 = uVar26;
LAB_0023c200:
      if (uVar13 == 0) {
        puVar10[uVar29] = 0;
        return puVar10;
      }
      uVar25 = 0;
      uVar26 = uVar29 - uVar12;
      do {
        if (puVar27[uVar25] == '\0') {
          puVar10[uVar29 + uVar25] = 0;
          return puVar10;
        }
        puVar10[uVar29 + uVar25] = puVar27[uVar25];
        lVar24 = uVar26 + uVar25;
        uVar25 = uVar25 + 1;
      } while ((lVar24 != -1) && (uVar25 < uVar13));
      puVar27 = (undefined1 *)0x0;
    } while ((uVar29 - uVar12) + uVar25 == 0);
    puVar10[uVar29 + uVar25] = 0;
    return puVar10;
  }
  if (uVar12 < 0x10) {
    if (3 < uVar12) {
      uVar25 = uVar12 >> 1 & 4;
      lVar24 = uVar12 - 4;
      lVar28 = lVar24 - uVar25;
      uVar30 = puVar11[2];
      uVar1 = puVar11[1];
      uVar6 = *puVar11;
      puVar9[3] = puVar11[3];
      puVar9[2] = uVar30;
      puVar9[1] = uVar1;
      *puVar9 = uVar6;
      uVar30 = puVar11[uVar25 + 3];
      uVar1 = puVar11[uVar25 + 2];
      uVar6 = puVar11[uVar25 + 1];
      puVar9[uVar25] = puVar11[uVar25];
      puVar9[uVar25 + 3] = uVar30;
      puVar9[uVar25 + 2] = uVar1;
      puVar9[uVar25 + 1] = uVar6;
      uVar30 = puVar11[lVar28 + 3];
      uVar1 = puVar11[lVar28 + 2];
      uVar6 = puVar11[lVar28 + 1];
      puVar9[lVar28] = puVar11[lVar28];
      puVar9[lVar28 + 3] = uVar30;
      puVar9[lVar28 + 2] = uVar1;
      puVar9[lVar28 + 1] = uVar6;
      uVar30 = puVar11[uVar12 - 1];
      uVar1 = puVar11[uVar12 - 2];
      uVar6 = puVar11[uVar12 - 3];
      puVar9[lVar24] = puVar11[lVar24];
      puVar9[uVar12 - 1] = uVar30;
      puVar9[uVar12 - 2] = uVar1;
      puVar9[uVar12 - 3] = uVar6;
      return puVar9;
    }
    if (uVar12 != 0) {
      uVar30 = puVar11[uVar12 >> 1];
      uVar1 = puVar11[uVar12 - 1];
      *puVar9 = *puVar11;
      puVar9[uVar12 >> 1] = uVar30;
      puVar9[uVar12 - 1] = uVar1;
      return puVar9;
    }
  }
  else {
    uVar30 = *puVar11;
    uVar1 = puVar11[1];
    uVar6 = puVar11[2];
    uVar2 = puVar11[3];
    uVar3 = puVar11[6];
    uVar4 = puVar11[5];
    uVar5 = puVar11[4];
    puVar9[7] = puVar11[7];
    puVar9[6] = uVar3;
    puVar9[5] = uVar4;
    puVar9[4] = uVar5;
    puVar9[3] = uVar2;
    puVar9[2] = uVar6;
    puVar9[1] = uVar1;
    *puVar9 = uVar30;
    lVar24 = 8 - ((ulonglong)puVar11 & 7);
    puVar8 = puVar9 + lVar24;
    puVar27 = puVar11 + lVar24;
    uVar25 = uVar12 - lVar24 >> 3;
    do {
      uVar30 = *puVar27;
      uVar1 = puVar27[1];
      uVar6 = puVar27[2];
      uVar2 = puVar27[3];
      uVar3 = puVar27[6];
      uVar4 = puVar27[5];
      uVar5 = puVar27[4];
      puVar8[7] = puVar27[7];
      puVar8[6] = uVar3;
      puVar8[5] = uVar4;
      puVar8[4] = uVar5;
      puVar8[3] = uVar2;
      puVar8[2] = uVar6;
      puVar8[1] = uVar1;
      *puVar8 = uVar30;
      uVar25 = uVar25 - 1;
      puVar27 = puVar27 + 8;
      puVar8 = puVar8 + 8;
    } while (uVar25 != 0);
    uVar30 = puVar11[uVar12 - 7];
    uVar1 = puVar11[uVar12 - 6];
    uVar6 = puVar11[uVar12 - 5];
    uVar2 = puVar11[uVar12 - 4];
    uVar3 = puVar11[uVar12 - 1];
    uVar4 = puVar11[uVar12 - 2];
    uVar5 = puVar11[uVar12 - 3];
    puVar9[uVar12 - 8] = puVar11[uVar12 - 8];
    puVar9[uVar12 - 1] = uVar3;
    puVar9[uVar12 - 2] = uVar4;
    puVar9[uVar12 - 3] = uVar5;
    puVar9[uVar12 - 4] = uVar2;
    puVar9[uVar12 - 5] = uVar6;
    puVar9[uVar12 - 6] = uVar1;
    puVar9[uVar12 - 7] = uVar30;
  }
  return puVar9;
}

