
/* WARNING: Removing unreachable block (ram,0x0043ec50) */
/* WARNING: Removing unreachable block (ram,0x0043ede0) */
/* WARNING: Removing unreachable block (ram,0x0043ee20) */
/* WARNING: Removing unreachable block (ram,0x0043edac) */
/* WARNING: Removing unreachable block (ram,0x0043ee34) */
/* WARNING: Removing unreachable block (ram,0x0043ed0c) */

undefined1 *
__memset_chk(undefined1 *param_1,undefined1 *param_2,ulonglong param_3,ulonglong param_4,
            ulonglong param_5,undefined8 param_6)

{
  code *pcVar1;
  undefined1 uVar3;
  ulonglong uVar2;
  undefined1 uVar4;
  undefined1 uVar5;
  undefined1 uVar6;
  undefined1 *puVar7;
  undefined1 *puVar8;
  undefined1 *puVar9;
  undefined1 *__src;
  undefined1 *puVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  undefined8 uVar13;
  undefined8 uVar14;
  undefined8 in_o7;
  undefined8 uVar15;
  undefined8 uVar16;
  undefined8 uVar17;
  undefined8 uVar18;
  longlong *plVar19;
  ulonglong uVar20;
  undefined8 uVar21;
  undefined8 uVar22;
  undefined8 uVar23;
  undefined8 uVar24;
  undefined8 uVar25;
  longlong lVar26;
  undefined1 uVar27;
  ulonglong uVar28;
  undefined1 uVar32;
  undefined1 *puVar29;
  longlong lVar30;
  ulonglong uVar31;
  undefined1 uVar33;
  int in_CWP;
  int iVar34;
  
  puVar8 = (undefined1 *)((longlong)register0x00000070 + -0x80);
  uVar3 = true;
  uVar17 = 0;
  uVar18 = 0;
  uVar21 = 0;
  uVar22 = 0;
  uVar23 = 0;
  uVar24 = 0;
  uVar25 = 0;
  iVar34 = in_CWP + 1;
  if (param_3 <= param_4) {
    if (0x10 < param_3) {
      lVar26 = ((ulonglong)param_2 & 0xff) * 0x101010101010101;
      param_1[7] = (char)lVar26;
      uVar27 = (undefined1)((ulonglong)lVar26 >> 8);
      param_1[6] = uVar27;
      uVar32 = (undefined1)((ulonglong)lVar26 >> 0x10);
      param_1[5] = uVar32;
      uVar33 = (undefined1)((ulonglong)lVar26 >> 0x18);
      param_1[4] = uVar33;
      uVar3 = (undefined1)((ulonglong)lVar26 >> 0x20);
      param_1[3] = uVar3;
      uVar4 = (undefined1)((ulonglong)lVar26 >> 0x28);
      param_1[2] = uVar4;
      uVar5 = (undefined1)((ulonglong)lVar26 >> 0x30);
      param_1[1] = uVar5;
      uVar6 = (undefined1)((ulonglong)lVar26 >> 0x38);
      *param_1 = uVar6;
      plVar19 = (longlong *)((ulonglong)param_1 & 0xfffffffffffffff8);
      uVar20 = (ulonglong)(param_1 + (param_3 - (longlong)plVar19) + -9) >> 3;
      do {
        plVar19 = plVar19 + 1;
        *plVar19 = lVar26;
        uVar20 = uVar20 - 1;
      } while (uVar20 != 0);
      param_1[param_3 - 1] = (char)lVar26;
      param_1[param_3 - 2] = uVar27;
      param_1[param_3 - 3] = uVar32;
      param_1[param_3 - 4] = uVar33;
      param_1[param_3 - 5] = uVar3;
      param_1[param_3 - 6] = uVar4;
      param_1[param_3 - 7] = uVar5;
      param_1[param_3 - 8] = uVar6;
      return param_1;
    }
    if (param_3 != 0) {
      if (4 < param_3) {
        if (param_3 < 9) {
          lVar26 = ((ulonglong)param_2 & 0xff) * 0x1010101;
          param_1[3] = (char)lVar26;
          uVar3 = (undefined1)((ulonglong)lVar26 >> 8);
          param_1[2] = uVar3;
          uVar4 = (undefined1)((ulonglong)lVar26 >> 0x10);
          param_1[1] = uVar4;
          uVar5 = (undefined1)((ulonglong)lVar26 >> 0x18);
          *param_1 = uVar5;
          param_1[param_3 - 2] = uVar3;
          param_1[param_3 - 1] = (char)lVar26;
          param_1[param_3 - 4] = uVar5;
          param_1[param_3 - 3] = uVar4;
          return param_1;
        }
        lVar26 = ((ulonglong)param_2 & 0xff) * 0x101010101010101;
        param_1[7] = (char)lVar26;
        uVar27 = (undefined1)((ulonglong)lVar26 >> 8);
        param_1[6] = uVar27;
        uVar32 = (undefined1)((ulonglong)lVar26 >> 0x10);
        param_1[5] = uVar32;
        uVar33 = (undefined1)((ulonglong)lVar26 >> 0x18);
        param_1[4] = uVar33;
        uVar3 = (undefined1)((ulonglong)lVar26 >> 0x20);
        param_1[3] = uVar3;
        uVar4 = (undefined1)((ulonglong)lVar26 >> 0x28);
        param_1[2] = uVar4;
        uVar5 = (undefined1)((ulonglong)lVar26 >> 0x30);
        param_1[1] = uVar5;
        uVar6 = (undefined1)((ulonglong)lVar26 >> 0x38);
        *param_1 = uVar6;
        param_1[param_3 - 2] = uVar27;
        param_1[param_3 - 1] = (char)lVar26;
        param_1[param_3 - 4] = uVar33;
        param_1[param_3 - 3] = uVar32;
        param_1[param_3 - 6] = uVar4;
        param_1[param_3 - 5] = uVar3;
        param_1[param_3 - 8] = uVar6;
        param_1[param_3 - 7] = uVar5;
        return param_1;
      }
      uVar3 = SUB81(param_2,0);
      if (2 < param_3) {
        param_1[1] = uVar3;
        uVar4 = (undefined1)(((ulonglong)param_2 & 0xff) / 1);
        *param_1 = uVar4;
        param_1[param_3 - 1] = uVar3;
        param_1[param_3 - 2] = uVar4;
        return param_1;
      }
      *param_1 = uVar3;
      param_1[param_3 - 1] = uVar3;
    }
    return param_1;
  }
  pcVar1 = (code *)sw_trap(5);
  puVar7 = param_1;
  __src = param_2;
  uVar20 = param_3;
  uVar28 = param_4;
  uVar31 = param_5;
  uVar13 = param_6;
  uVar15 = in_o7;
  (*pcVar1)();
  puVar29 = (undefined1 *)((longlong)register0x00000070 + -0x100);
  if (!(bool)uVar3) {
    *(undefined1 **)(iVar34 * 0x80 + 0x8000) = param_1;
    *(undefined1 **)((iVar34 * 0x10 + 1) * 8 + 0x8000) = param_2;
    *(ulonglong *)((iVar34 * 0x10 + 2) * 8 + 0x8000) = param_3;
    *(ulonglong *)((iVar34 * 0x10 + 3) * 8 + 0x8000) = param_4;
    *(ulonglong *)((iVar34 * 0x10 + 4) * 8 + 0x8000) = param_5;
    *(undefined8 *)((iVar34 * 0x10 + 5) * 8 + 0x8000) = param_6;
    *(BADSPACEBASE **)((iVar34 * 0x10 + 6) * 8 + 0x8000) = register0x00000070;
    *(undefined8 *)((iVar34 * 0x10 + 7) * 8 + 0x8000) = in_o7;
    *(undefined8 *)((iVar34 * 0x10 + 8) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar34 * 0x10 + 9) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar34 * 0x10 + 10) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar34 * 0x10 + 0xb) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar34 * 0x10 + 0xc) * 8 + 0x8000) = uVar22;
    *(undefined8 *)((iVar34 * 0x10 + 0xd) * 8 + 0x8000) = uVar23;
    *(undefined8 *)((iVar34 * 0x10 + 0xe) * 8 + 0x8000) = uVar24;
    *(undefined8 *)((iVar34 * 0x10 + 0xf) * 8 + 0x8000) = uVar25;
  }
  uVar17 = 0;
  uVar18 = 0;
  uVar21 = 0;
  uVar22 = 0;
  uVar23 = 0;
  uVar24 = 0;
  uVar25 = 0;
  iVar34 = iVar34 + 1;
  if (uVar20 <= uVar28) {
    puVar8 = memmove(puVar7,__src,(size_t)uVar20);
    return puVar8;
  }
  pcVar1 = (code *)sw_trap(5);
  puVar9 = puVar7;
  puVar10 = __src;
  uVar11 = uVar20;
  uVar2 = uVar28;
  uVar12 = uVar31;
  uVar14 = uVar13;
  uVar16 = uVar15;
  (*pcVar1)();
  if (!(bool)uVar3) {
    *(undefined1 **)(iVar34 * 0x80 + 0x8000) = puVar7;
    *(undefined1 **)((iVar34 * 0x10 + 1) * 8 + 0x8000) = __src;
    *(ulonglong *)((iVar34 * 0x10 + 2) * 8 + 0x8000) = uVar20;
    *(ulonglong *)((iVar34 * 0x10 + 3) * 8 + 0x8000) = uVar28;
    *(ulonglong *)((iVar34 * 0x10 + 4) * 8 + 0x8000) = uVar31;
    *(undefined8 *)((iVar34 * 0x10 + 5) * 8 + 0x8000) = uVar13;
    *(undefined1 **)((iVar34 * 0x10 + 6) * 8 + 0x8000) = puVar8;
    *(undefined8 *)((iVar34 * 0x10 + 7) * 8 + 0x8000) = uVar15;
    *(undefined8 *)((iVar34 * 0x10 + 8) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar34 * 0x10 + 9) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar34 * 0x10 + 10) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar34 * 0x10 + 0xb) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar34 * 0x10 + 0xc) * 8 + 0x8000) = uVar22;
    *(undefined8 *)((iVar34 * 0x10 + 0xd) * 8 + 0x8000) = uVar23;
    *(undefined8 *)((iVar34 * 0x10 + 0xe) * 8 + 0x8000) = uVar24;
    *(undefined8 *)((iVar34 * 0x10 + 0xf) * 8 + 0x8000) = uVar25;
  }
  uVar17 = 0;
  uVar18 = 0;
  uVar21 = 0;
  uVar22 = 0;
  uVar23 = 0;
  uVar24 = 0;
  uVar25 = 0;
  iVar34 = iVar34 + 1;
  if (uVar11 <= uVar2) {
    if (uVar11 < 0x10) {
      if (3 < uVar11) {
        uVar20 = uVar11 >> 1 & 4;
        lVar26 = uVar11 - 4;
        lVar30 = lVar26 - uVar20;
        uVar3 = puVar10[2];
        uVar4 = puVar10[1];
        uVar5 = *puVar10;
        puVar9[3] = puVar10[3];
        puVar9[2] = uVar3;
        puVar9[1] = uVar4;
        *puVar9 = uVar5;
        uVar3 = puVar10[uVar20 + 3];
        uVar4 = puVar10[uVar20 + 2];
        uVar5 = puVar10[uVar20 + 1];
        puVar9[uVar20] = puVar10[uVar20];
        puVar9[uVar20 + 3] = uVar3;
        puVar9[uVar20 + 2] = uVar4;
        puVar9[uVar20 + 1] = uVar5;
        uVar3 = puVar10[lVar30 + 3];
        uVar4 = puVar10[lVar30 + 2];
        uVar5 = puVar10[lVar30 + 1];
        puVar9[lVar30] = puVar10[lVar30];
        puVar9[lVar30 + 3] = uVar3;
        puVar9[lVar30 + 2] = uVar4;
        puVar9[lVar30 + 1] = uVar5;
        uVar3 = puVar10[uVar11 - 1];
        uVar4 = puVar10[uVar11 - 2];
        uVar5 = puVar10[uVar11 - 3];
        puVar9[lVar26] = puVar10[lVar26];
        puVar9[uVar11 - 1] = uVar3;
        puVar9[uVar11 - 2] = uVar4;
        puVar9[uVar11 - 3] = uVar5;
        return puVar9;
      }
      if (uVar11 != 0) {
        uVar3 = puVar10[uVar11 >> 1];
        uVar4 = puVar10[uVar11 - 1];
        *puVar9 = *puVar10;
        puVar9[uVar11 >> 1] = uVar3;
        puVar9[uVar11 - 1] = uVar4;
        return puVar9;
      }
    }
    else {
      uVar3 = *puVar10;
      uVar4 = puVar10[1];
      uVar5 = puVar10[2];
      uVar6 = puVar10[3];
      uVar27 = puVar10[6];
      uVar32 = puVar10[5];
      uVar33 = puVar10[4];
      puVar9[7] = puVar10[7];
      puVar9[6] = uVar27;
      puVar9[5] = uVar32;
      puVar9[4] = uVar33;
      puVar9[3] = uVar6;
      puVar9[2] = uVar5;
      puVar9[1] = uVar4;
      *puVar9 = uVar3;
      lVar26 = 8 - ((ulonglong)puVar10 & 7);
      puVar8 = puVar9 + lVar26;
      puVar29 = puVar10 + lVar26;
      uVar20 = uVar11 - lVar26 >> 3;
      do {
        uVar3 = *puVar29;
        uVar4 = puVar29[1];
        uVar5 = puVar29[2];
        uVar6 = puVar29[3];
        uVar27 = puVar29[6];
        uVar32 = puVar29[5];
        uVar33 = puVar29[4];
        puVar8[7] = puVar29[7];
        puVar8[6] = uVar27;
        puVar8[5] = uVar32;
        puVar8[4] = uVar33;
        puVar8[3] = uVar6;
        puVar8[2] = uVar5;
        puVar8[1] = uVar4;
        *puVar8 = uVar3;
        uVar20 = uVar20 - 1;
        puVar29 = puVar29 + 8;
        puVar8 = puVar8 + 8;
      } while (uVar20 != 0);
      uVar3 = puVar10[uVar11 - 7];
      uVar4 = puVar10[uVar11 - 6];
      uVar5 = puVar10[uVar11 - 5];
      uVar6 = puVar10[uVar11 - 4];
      uVar27 = puVar10[uVar11 - 1];
      uVar32 = puVar10[uVar11 - 2];
      uVar33 = puVar10[uVar11 - 3];
      puVar9[uVar11 - 8] = puVar10[uVar11 - 8];
      puVar9[uVar11 - 1] = uVar27;
      puVar9[uVar11 - 2] = uVar32;
      puVar9[uVar11 - 3] = uVar33;
      puVar9[uVar11 - 4] = uVar6;
      puVar9[uVar11 - 5] = uVar5;
      puVar9[uVar11 - 6] = uVar4;
      puVar9[uVar11 - 7] = uVar3;
    }
    return puVar9;
  }
  pcVar1 = (code *)sw_trap(5);
  puVar7 = puVar9;
  puVar8 = puVar10;
  uVar20 = uVar11;
  uVar28 = uVar2;
  uVar31 = uVar12;
  (*pcVar1)();
  if (!(bool)uVar3) {
    *(undefined1 **)(iVar34 * 0x80 + 0x8000) = puVar9;
    *(undefined1 **)((iVar34 * 0x10 + 1) * 8 + 0x8000) = puVar10;
    *(ulonglong *)((iVar34 * 0x10 + 2) * 8 + 0x8000) = uVar11;
    *(ulonglong *)((iVar34 * 0x10 + 3) * 8 + 0x8000) = uVar2;
    *(ulonglong *)((iVar34 * 0x10 + 4) * 8 + 0x8000) = uVar12;
    *(undefined8 *)((iVar34 * 0x10 + 5) * 8 + 0x8000) = uVar14;
    *(undefined1 **)((iVar34 * 0x10 + 6) * 8 + 0x8000) = puVar29;
    *(undefined8 *)((iVar34 * 0x10 + 7) * 8 + 0x8000) = uVar16;
    *(undefined8 *)((iVar34 * 0x10 + 8) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar34 * 0x10 + 9) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar34 * 0x10 + 10) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar34 * 0x10 + 0xb) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar34 * 0x10 + 0xc) * 8 + 0x8000) = uVar22;
    *(undefined8 *)((iVar34 * 0x10 + 0xd) * 8 + 0x8000) = uVar23;
    *(undefined8 *)((iVar34 * 0x10 + 0xe) * 8 + 0x8000) = uVar24;
    *(undefined8 *)((iVar34 * 0x10 + 0xf) * 8 + 0x8000) = uVar25;
  }
  if (uVar28 != 0) {
    uVar31 = 0;
    do {
      uVar11 = uVar28;
      if (puVar7[uVar31] == '\0') goto LAB_0043f0a0;
      uVar31 = uVar31 + 1;
    } while (uVar31 != uVar28);
  }
  do {
    pcVar1 = (code *)sw_trap(5);
    (*pcVar1)();
    uVar11 = uVar28;
LAB_0043f0a0:
    if (uVar20 == 0) {
      puVar7[uVar31] = 0;
      return puVar7;
    }
    uVar2 = 0;
    uVar28 = uVar31 - uVar11;
    do {
      if (puVar8[uVar2] == '\0') {
        puVar7[uVar31 + uVar2] = 0;
        return puVar7;
      }
      puVar7[uVar31 + uVar2] = puVar8[uVar2];
      lVar26 = uVar28 + uVar2;
      uVar2 = uVar2 + 1;
    } while ((lVar26 != -1) && (uVar2 < uVar20));
    puVar8 = (undefined1 *)0x0;
  } while ((uVar31 - uVar11) + uVar2 == 0);
  puVar7[uVar31 + uVar2] = 0;
  return puVar7;
}

