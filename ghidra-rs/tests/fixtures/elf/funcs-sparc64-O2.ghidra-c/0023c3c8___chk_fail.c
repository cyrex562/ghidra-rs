
/* WARNING: Removing unreachable block (ram,0x0023c3c8) */

undefined1 *
__chk_fail(undefined1 *param_1,undefined1 *param_2,ulonglong param_3,undefined8 param_4,
          undefined8 param_5,undefined8 param_6)

{
  undefined1 uVar1;
  undefined1 uVar2;
  undefined1 uVar3;
  undefined1 uVar4;
  undefined1 uVar5;
  undefined1 uVar6;
  undefined1 uVar7;
  undefined1 uVar8;
  undefined1 uVar9;
  undefined1 uVar10;
  undefined1 uVar11;
  undefined1 uVar12;
  undefined1 uVar13;
  undefined1 uVar14;
  undefined1 uVar15;
  code *pcVar16;
  undefined2 uVar17;
  undefined2 uVar18;
  undefined2 uVar19;
  undefined2 uVar20;
  undefined1 *puVar21;
  undefined1 *puVar22;
  ulonglong uVar23;
  undefined8 in_o7;
  undefined8 uVar24;
  undefined8 uVar25;
  undefined8 uVar26;
  undefined8 uVar27;
  undefined8 uVar28;
  undefined8 uVar29;
  undefined8 uVar30;
  undefined1 *puVar31;
  longlong lVar32;
  ulonglong uVar33;
  longlong lVar34;
  bool bVar35;
  int in_CWP;
  int iVar36;
  
  bVar35 = true;
  uVar24 = 0;
  uVar25 = 0;
  uVar26 = 0;
  uVar27 = 0;
  uVar28 = 0;
  uVar29 = 0;
  uVar30 = 0;
  iVar36 = in_CWP + 1;
  pcVar16 = (code *)sw_trap(5);
  puVar22 = param_1;
  puVar31 = param_2;
  uVar23 = param_3;
  (*pcVar16)();
  if (!bVar35) {
    *(undefined1 **)(iVar36 * 0x80 + 0x8000) = param_1;
    *(undefined1 **)((iVar36 * 0x10 + 1) * 8 + 0x8000) = param_2;
    *(ulonglong *)((iVar36 * 0x10 + 2) * 8 + 0x8000) = param_3;
    *(undefined8 *)((iVar36 * 0x10 + 3) * 8 + 0x8000) = param_4;
    *(undefined8 *)((iVar36 * 0x10 + 4) * 8 + 0x8000) = param_5;
    *(undefined8 *)((iVar36 * 0x10 + 5) * 8 + 0x8000) = param_6;
    *(BADSPACEBASE **)((iVar36 * 0x10 + 6) * 8 + 0x8000) = register0x00000070;
    *(undefined8 *)((iVar36 * 0x10 + 7) * 8 + 0x8000) = in_o7;
    *(undefined8 *)((iVar36 * 0x10 + 8) * 8 + 0x8000) = uVar24;
    *(undefined8 *)((iVar36 * 0x10 + 9) * 8 + 0x8000) = uVar25;
    *(undefined8 *)((iVar36 * 0x10 + 10) * 8 + 0x8000) = uVar26;
    *(undefined8 *)((iVar36 * 0x10 + 0xb) * 8 + 0x8000) = uVar26;
    *(undefined8 *)((iVar36 * 0x10 + 0xc) * 8 + 0x8000) = uVar27;
    *(undefined8 *)((iVar36 * 0x10 + 0xd) * 8 + 0x8000) = uVar28;
    *(undefined8 *)((iVar36 * 0x10 + 0xe) * 8 + 0x8000) = uVar29;
    *(undefined8 *)((iVar36 * 0x10 + 0xf) * 8 + 0x8000) = uVar30;
  }
  if (uVar23 < 0x10) {
    if (3 < uVar23) {
      uVar33 = uVar23 >> 1 & 4;
      lVar32 = uVar23 - 4;
      lVar34 = lVar32 - uVar33;
      uVar1 = *puVar31;
      uVar2 = puVar31[1];
      uVar3 = puVar31[2];
      uVar4 = puVar31[uVar33 + 1];
      uVar5 = puVar31[uVar33 + 2];
      uVar6 = puVar31[uVar33 + 3];
      uVar7 = puVar31[uVar33];
      uVar8 = puVar31[lVar34 + 1];
      uVar9 = puVar31[lVar34 + 2];
      uVar10 = puVar31[lVar34 + 3];
      uVar11 = puVar31[lVar34];
      uVar12 = puVar31[uVar23 - 3];
      uVar13 = puVar31[uVar23 - 1];
      uVar14 = puVar31[uVar23 - 2];
      uVar15 = puVar31[lVar32];
      puVar22[3] = puVar31[3];
      puVar22[2] = uVar3;
      puVar22[1] = uVar2;
      *puVar22 = uVar1;
      puVar22[uVar33] = uVar7;
      puVar22[uVar33 + 3] = uVar6;
      puVar22[uVar33 + 2] = uVar5;
      puVar22[uVar33 + 1] = uVar4;
      puVar22[lVar34] = uVar11;
      puVar22[lVar34 + 3] = uVar10;
      puVar22[lVar34 + 2] = uVar9;
      puVar22[lVar34 + 1] = uVar8;
      puVar22[lVar32] = uVar15;
      puVar22[uVar23 - 2] = uVar14;
      puVar22[uVar23 - 1] = uVar13;
      puVar22[uVar23 - 3] = uVar12;
      return puVar22;
    }
    if (uVar23 != 0) {
      uVar1 = puVar31[uVar23 >> 1];
      uVar2 = puVar31[uVar23 - 1];
      *puVar22 = *puVar31;
      puVar22[uVar23 >> 1] = uVar1;
      puVar22[uVar23 - 1] = uVar2;
    }
    return puVar22;
  }
  if (puVar22 <= puVar31) {
    uVar17 = *(undefined2 *)(puVar31 + 6);
    uVar1 = puVar31[5];
    uVar2 = puVar31[4];
    uVar18 = *(undefined2 *)(puVar31 + 2);
    uVar3 = puVar31[1];
    uVar4 = *puVar31;
    uVar19 = *(undefined2 *)(puVar31 + (uVar23 - 2));
    uVar5 = puVar31[uVar23 - 3];
    uVar6 = puVar31[uVar23 - 4];
    uVar20 = *(undefined2 *)(puVar31 + (uVar23 - 6));
    uVar7 = puVar31[uVar23 - 8];
    uVar8 = puVar31[uVar23 - 7];
    lVar32 = 8 - ((ulonglong)puVar31 & 7);
    uVar33 = uVar23 - lVar32 >> 3;
    do {
      uVar9 = puVar31[lVar32 + 1];
      uVar10 = puVar31[lVar32 + 2];
      uVar11 = puVar31[lVar32 + 3];
      uVar12 = puVar31[lVar32 + 4];
      uVar13 = puVar31[lVar32 + 7];
      uVar14 = puVar31[lVar32 + 6];
      uVar15 = puVar31[lVar32 + 5];
      puVar22[lVar32] = puVar31[lVar32];
      puVar22[lVar32 + 7] = uVar13;
      puVar22[lVar32 + 6] = uVar14;
      puVar22[lVar32 + 5] = uVar15;
      puVar22[lVar32 + 4] = uVar12;
      puVar22[lVar32 + 3] = uVar11;
      puVar22[lVar32 + 2] = uVar10;
      puVar22[lVar32 + 1] = uVar9;
      uVar33 = uVar33 - 1;
      lVar32 = lVar32 + 8;
    } while (uVar33 != 0);
    puVar22[uVar23 - 8] = uVar7;
    puVar22[uVar23 - 1] = (char)uVar19;
    puVar22[uVar23 - 2] = (char)((ushort)uVar19 >> 8);
    puVar22[uVar23 - 3] = uVar5;
    puVar22[uVar23 - 4] = uVar6;
    puVar22[uVar23 - 5] = (char)uVar20;
    puVar22[uVar23 - 6] = (char)((ushort)uVar20 >> 8);
    puVar22[uVar23 - 7] = uVar8;
    puVar22[6] = (char)((ushort)uVar17 >> 8);
    puVar22[7] = (char)uVar17;
    puVar22[4] = uVar2;
    puVar22[5] = uVar1;
    puVar22[2] = (char)((ushort)uVar18 >> 8);
    puVar22[3] = (char)uVar18;
    *puVar22 = uVar4;
    puVar22[1] = uVar3;
    return puVar22;
  }
  uVar17 = *(undefined2 *)(puVar31 + (uVar23 - 2));
  uVar1 = puVar31[uVar23 - 3];
  uVar2 = puVar31[uVar23 - 4];
  uVar18 = *(undefined2 *)(puVar31 + (uVar23 - 6));
  uVar3 = puVar31[uVar23 - 8];
  uVar4 = puVar31[uVar23 - 7];
  uVar19 = *(undefined2 *)(puVar31 + 6);
  uVar5 = puVar31[5];
  uVar6 = puVar31[4];
  uVar20 = *(undefined2 *)(puVar31 + 2);
  uVar7 = puVar31[1];
  uVar8 = *puVar31;
  uVar33 = ((ulonglong)(puVar22 + uVar23) & 0xfffffffffffffff8) - (longlong)puVar22 >> 3;
  if (uVar33 != 0) {
    puVar21 = (undefined1 *)(((ulonglong)(puVar22 + uVar23) & 0xfffffffffffffff8) - 8);
    puVar31 = puVar31 + ((longlong)puVar21 - (longlong)puVar22);
    do {
      uVar9 = *puVar31;
      uVar10 = puVar31[1];
      uVar11 = puVar31[2];
      uVar12 = puVar31[3];
      uVar13 = puVar31[6];
      uVar14 = puVar31[5];
      uVar15 = puVar31[4];
      puVar21[7] = puVar31[7];
      puVar21[6] = uVar13;
      puVar21[5] = uVar14;
      puVar21[4] = uVar15;
      puVar21[3] = uVar12;
      puVar21[2] = uVar11;
      puVar21[1] = uVar10;
      *puVar21 = uVar9;
      uVar33 = uVar33 - 1;
      puVar31 = puVar31 + -8;
      puVar21 = puVar21 + -8;
    } while (uVar33 != 0);
  }
  puVar22[7] = (char)uVar19;
  puVar22[6] = (char)((ushort)uVar19 >> 8);
  puVar22[5] = uVar5;
  puVar22[4] = uVar6;
  puVar22[3] = (char)uVar20;
  puVar22[2] = (char)((ushort)uVar20 >> 8);
  puVar22[1] = uVar7;
  *puVar22 = uVar8;
  puVar22[uVar23 - 8] = uVar3;
  puVar22[uVar23 - 2] = (char)((ushort)uVar17 >> 8);
  puVar22[uVar23 - 1] = (char)uVar17;
  puVar22[uVar23 - 4] = uVar2;
  puVar22[uVar23 - 3] = uVar1;
  puVar22[uVar23 - 6] = (char)((ushort)uVar18 >> 8);
  puVar22[uVar23 - 5] = (char)uVar18;
  puVar22[uVar23 - 7] = uVar4;
  return puVar22;
}

