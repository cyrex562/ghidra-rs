
/* WARNING: Removing unreachable block (ram,0x0047f524) */
/* WARNING: Removing unreachable block (ram,0x0047f740) */
/* WARNING: Removing unreachable block (ram,0x0047f548) */

ulonglong __subvdi3(ulonglong param_1,ulonglong param_2,undefined8 param_3,undefined8 param_4,
                   undefined8 param_5,undefined8 param_6)

{
  code *pcVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  undefined8 uVar10;
  undefined8 uVar11;
  undefined8 uVar12;
  undefined1 *puVar13;
  undefined1 *puVar14;
  undefined1 *puVar15;
  undefined8 in_o7;
  undefined8 uVar16;
  undefined8 uVar17;
  undefined8 uVar18;
  undefined8 uVar19;
  undefined8 uVar20;
  undefined8 uVar21;
  undefined8 uVar22;
  undefined8 uVar23;
  ulonglong uVar24;
  longlong lVar25;
  uint uVar26;
  ulonglong uVar27;
  undefined8 uVar28;
  ulonglong uVar29;
  undefined8 uVar30;
  undefined1 uVar31;
  int in_CWP;
  int iVar32;
  
  puVar13 = (undefined1 *)((longlong)register0x00000070 + -0x80);
  uVar31 = true;
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  uVar22 = 0;
  uVar23 = 0;
  iVar32 = in_CWP + 1;
  uVar24 = param_1 - param_2;
  uVar29 = uVar24 ^ param_1;
  uVar27 = uVar29 & (param_2 ^ param_1);
  if (-1 < (longlong)uVar27) {
    return uVar24;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar28 = param_4;
  uVar5 = param_5;
  uVar7 = param_6;
  uVar30 = in_o7;
  (*pcVar1)();
  puVar14 = (undefined1 *)((longlong)register0x00000070 + -0x100);
  if (!(bool)uVar31) {
    puVar15 = (undefined1 *)register0x00000070;
    *(ulonglong *)(iVar32 * 0x80 + 0x8000) = uVar24;
    *(ulonglong *)((iVar32 * 0x10 + 1) * 8 + 0x8000) = uVar27;
    *(ulonglong *)((iVar32 * 0x10 + 2) * 8 + 0x8000) = uVar29;
    *(undefined8 *)((iVar32 * 0x10 + 3) * 8 + 0x8000) = param_4;
    *(undefined8 *)((iVar32 * 0x10 + 4) * 8 + 0x8000) = param_5;
    *(undefined8 *)((iVar32 * 0x10 + 5) * 8 + 0x8000) = param_6;
    *(undefined1 **)((iVar32 * 0x10 + 6) * 8 + 0x8000) = puVar15;
    *(undefined8 *)((iVar32 * 0x10 + 7) * 8 + 0x8000) = in_o7;
    *(undefined8 *)((iVar32 * 0x10 + 8) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar32 * 0x10 + 9) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 10) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 0xb) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 0xc) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xd) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar32 * 0x10 + 0xe) * 8 + 0x8000) = uVar22;
    *(undefined8 *)((iVar32 * 0x10 + 0xf) * 8 + 0x8000) = uVar23;
  }
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  uVar22 = 0;
  uVar23 = 0;
  iVar32 = iVar32 + 1;
  uVar29 = param_1 - param_2;
  uVar27 = param_2 ^ param_1;
  uVar24 = (uVar29 ^ param_1) & uVar27;
  if ((uint)uVar24 < 0x80000000) {
    return (longlong)(int)uVar29;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar6 = uVar28;
  uVar9 = uVar5;
  uVar11 = uVar7;
  uVar8 = uVar30;
  (*pcVar1)();
  puVar15 = (undefined1 *)((longlong)register0x00000070 + -0x180);
  if (!(bool)uVar31) {
    *(ulonglong *)(iVar32 * 0x80 + 0x8000) = uVar24;
    *(ulonglong *)((iVar32 * 0x10 + 1) * 8 + 0x8000) = uVar27;
    *(ulonglong *)((iVar32 * 0x10 + 2) * 8 + 0x8000) = uVar29;
    *(undefined8 *)((iVar32 * 0x10 + 3) * 8 + 0x8000) = uVar28;
    *(undefined8 *)((iVar32 * 0x10 + 4) * 8 + 0x8000) = uVar5;
    *(undefined8 *)((iVar32 * 0x10 + 5) * 8 + 0x8000) = uVar7;
    *(undefined1 **)((iVar32 * 0x10 + 6) * 8 + 0x8000) = puVar13;
    *(undefined8 *)((iVar32 * 0x10 + 7) * 8 + 0x8000) = uVar30;
    *(undefined8 *)((iVar32 * 0x10 + 8) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar32 * 0x10 + 9) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 10) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 0xb) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 0xc) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xd) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar32 * 0x10 + 0xe) * 8 + 0x8000) = uVar22;
    *(undefined8 *)((iVar32 * 0x10 + 0xf) * 8 + 0x8000) = uVar23;
  }
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  uVar22 = 0;
  uVar23 = 0;
  iVar32 = iVar32 + 1;
  uVar24 = param_2 + param_1;
  uVar29 = uVar24 ^ param_1;
  uVar27 = uVar29 & (uVar24 ^ param_2);
  if (-1 < (longlong)uVar27) {
    return uVar24;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar28 = uVar6;
  uVar5 = uVar9;
  uVar7 = uVar11;
  uVar30 = uVar8;
  (*pcVar1)();
  puVar13 = (undefined1 *)((longlong)register0x00000070 + -0x200);
  if (!(bool)uVar31) {
    *(ulonglong *)(iVar32 * 0x80 + 0x8000) = uVar24;
    *(ulonglong *)((iVar32 * 0x10 + 1) * 8 + 0x8000) = uVar27;
    *(ulonglong *)((iVar32 * 0x10 + 2) * 8 + 0x8000) = uVar29;
    *(undefined8 *)((iVar32 * 0x10 + 3) * 8 + 0x8000) = uVar6;
    *(undefined8 *)((iVar32 * 0x10 + 4) * 8 + 0x8000) = uVar9;
    *(undefined8 *)((iVar32 * 0x10 + 5) * 8 + 0x8000) = uVar11;
    *(undefined1 **)((iVar32 * 0x10 + 6) * 8 + 0x8000) = puVar14;
    *(undefined8 *)((iVar32 * 0x10 + 7) * 8 + 0x8000) = uVar8;
    *(undefined8 *)((iVar32 * 0x10 + 8) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar32 * 0x10 + 9) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 10) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 0xb) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 0xc) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xd) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar32 * 0x10 + 0xe) * 8 + 0x8000) = uVar22;
    *(undefined8 *)((iVar32 * 0x10 + 0xf) * 8 + 0x8000) = uVar23;
  }
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  uVar22 = 0;
  uVar23 = 0;
  iVar32 = iVar32 + 1;
  uVar29 = param_2 + param_1;
  uVar27 = uVar29 ^ param_2;
  uVar24 = (uVar29 ^ param_1) & uVar27;
  if ((uint)uVar24 < 0x80000000) {
    return (longlong)(int)uVar29;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar6 = uVar28;
  uVar9 = uVar5;
  uVar11 = uVar7;
  uVar8 = uVar30;
  (*pcVar1)();
  puVar14 = (undefined1 *)((longlong)register0x00000070 + -0x280);
  if (!(bool)uVar31) {
    *(ulonglong *)(iVar32 * 0x80 + 0x8000) = uVar24;
    *(ulonglong *)((iVar32 * 0x10 + 1) * 8 + 0x8000) = uVar27;
    *(ulonglong *)((iVar32 * 0x10 + 2) * 8 + 0x8000) = uVar29;
    *(undefined8 *)((iVar32 * 0x10 + 3) * 8 + 0x8000) = uVar28;
    *(undefined8 *)((iVar32 * 0x10 + 4) * 8 + 0x8000) = uVar5;
    *(undefined8 *)((iVar32 * 0x10 + 5) * 8 + 0x8000) = uVar7;
    *(undefined1 **)((iVar32 * 0x10 + 6) * 8 + 0x8000) = puVar15;
    *(undefined8 *)((iVar32 * 0x10 + 7) * 8 + 0x8000) = uVar30;
    *(undefined8 *)((iVar32 * 0x10 + 8) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar32 * 0x10 + 9) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 10) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 0xb) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 0xc) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xd) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar32 * 0x10 + 0xe) * 8 + 0x8000) = uVar22;
    *(undefined8 *)((iVar32 * 0x10 + 0xf) * 8 + 0x8000) = uVar23;
  }
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  uVar22 = 0;
  uVar23 = 0;
  iVar32 = iVar32 + 1;
  uVar28 = 0x80000000;
  if ((int)param_1 != -0x80000000) {
    return (longlong)-(int)param_1;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar24 = param_1;
  uVar5 = param_3;
  uVar7 = uVar6;
  uVar30 = uVar9;
  uVar10 = uVar11;
  uVar12 = uVar8;
  (*pcVar1)();
  puVar15 = (undefined1 *)((longlong)register0x00000070 + -0x300);
  if (!(bool)uVar31) {
    *(ulonglong *)(iVar32 * 0x80 + 0x8000) = param_1;
    *(undefined8 *)((iVar32 * 0x10 + 1) * 8 + 0x8000) = uVar28;
    *(undefined8 *)((iVar32 * 0x10 + 2) * 8 + 0x8000) = param_3;
    *(undefined8 *)((iVar32 * 0x10 + 3) * 8 + 0x8000) = uVar6;
    *(undefined8 *)((iVar32 * 0x10 + 4) * 8 + 0x8000) = uVar9;
    *(undefined8 *)((iVar32 * 0x10 + 5) * 8 + 0x8000) = uVar11;
    *(undefined1 **)((iVar32 * 0x10 + 6) * 8 + 0x8000) = puVar13;
    *(undefined8 *)((iVar32 * 0x10 + 7) * 8 + 0x8000) = uVar8;
    *(undefined8 *)((iVar32 * 0x10 + 8) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar32 * 0x10 + 9) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 10) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 0xb) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 0xc) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xd) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar32 * 0x10 + 0xe) * 8 + 0x8000) = uVar22;
    *(undefined8 *)((iVar32 * 0x10 + 0xf) * 8 + 0x8000) = uVar23;
  }
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  uVar22 = 0;
  uVar23 = 0;
  iVar32 = iVar32 + 1;
  uVar28 = 0x8000000000000000;
  uVar27 = param_2 | uVar24 ^ 0x8000000000000000;
  if (uVar27 != 0) {
    return -(uVar24 + (param_2 != 0));
  }
  pcVar1 = (code *)sw_trap(5);
  uVar29 = uVar24;
  uVar3 = param_2;
  uVar6 = uVar30;
  uVar9 = uVar10;
  uVar11 = uVar12;
  (*pcVar1)();
  puVar13 = (undefined1 *)((longlong)register0x00000070 + -0x380);
  if (!(bool)uVar31) {
    *(ulonglong *)(iVar32 * 0x80 + 0x8000) = uVar24;
    *(ulonglong *)((iVar32 * 0x10 + 1) * 8 + 0x8000) = param_2;
    *(ulonglong *)((iVar32 * 0x10 + 2) * 8 + 0x8000) = uVar27;
    *(undefined8 *)((iVar32 * 0x10 + 3) * 8 + 0x8000) = uVar28;
    *(undefined8 *)((iVar32 * 0x10 + 4) * 8 + 0x8000) = uVar30;
    *(undefined8 *)((iVar32 * 0x10 + 5) * 8 + 0x8000) = uVar10;
    *(undefined1 **)((iVar32 * 0x10 + 6) * 8 + 0x8000) = puVar14;
    *(undefined8 *)((iVar32 * 0x10 + 7) * 8 + 0x8000) = uVar12;
    *(undefined8 *)((iVar32 * 0x10 + 8) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar32 * 0x10 + 9) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 10) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 0xb) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 0xc) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xd) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar32 * 0x10 + 0xe) * 8 + 0x8000) = uVar22;
    *(undefined8 *)((iVar32 * 0x10 + 0xf) * 8 + 0x8000) = uVar23;
  }
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  uVar22 = 0;
  uVar23 = 0;
  iVar32 = iVar32 + 1;
  uVar30 = 0x8000000000000000;
  uVar28 = 0x8000000000000000;
  if (uVar29 != 0x8000000000000000) {
    return -uVar29;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar8 = uVar7;
  uVar10 = uVar6;
  uVar12 = uVar9;
  uVar16 = uVar11;
  (*pcVar1)();
  puVar14 = (undefined1 *)((longlong)register0x00000070 + -0x400);
  if (!(bool)uVar31) {
    *(undefined8 *)(iVar32 * 0x80 + 0x8000) = 0x8000000000000000;
    *(undefined8 *)((iVar32 * 0x10 + 1) * 8 + 0x8000) = uVar28;
    *(undefined8 *)((iVar32 * 0x10 + 2) * 8 + 0x8000) = uVar30;
    *(undefined8 *)((iVar32 * 0x10 + 3) * 8 + 0x8000) = uVar7;
    *(undefined8 *)((iVar32 * 0x10 + 4) * 8 + 0x8000) = uVar6;
    *(undefined8 *)((iVar32 * 0x10 + 5) * 8 + 0x8000) = uVar9;
    *(undefined1 **)((iVar32 * 0x10 + 6) * 8 + 0x8000) = puVar15;
    *(undefined8 *)((iVar32 * 0x10 + 7) * 8 + 0x8000) = uVar11;
    *(undefined8 *)((iVar32 * 0x10 + 8) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar32 * 0x10 + 9) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 10) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 0xb) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 0xc) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xd) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar32 * 0x10 + 0xe) * 8 + 0x8000) = uVar22;
    *(undefined8 *)((iVar32 * 0x10 + 0xf) * 8 + 0x8000) = uVar23;
  }
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  uVar22 = 0;
  uVar23 = 0;
  iVar32 = iVar32 + 1;
  uVar24 = -(uVar29 + (uVar3 != 0));
  uVar27 = uVar29;
  if ((longlong)uVar29 < 0) {
    uVar27 = uVar24;
  }
  if (-1 < (longlong)uVar27) {
    return uVar27;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar2 = uVar29;
  uVar4 = uVar3;
  uVar28 = uVar10;
  uVar7 = uVar12;
  uVar30 = uVar16;
  (*pcVar1)();
  puVar15 = (undefined1 *)((longlong)register0x00000070 + -0x480);
  if (!(bool)uVar31) {
    *(ulonglong *)(iVar32 * 0x80 + 0x8000) = uVar29;
    *(ulonglong *)((iVar32 * 0x10 + 1) * 8 + 0x8000) = uVar3;
    *(ulonglong *)((iVar32 * 0x10 + 2) * 8 + 0x8000) = uVar27;
    *(ulonglong *)((iVar32 * 0x10 + 3) * 8 + 0x8000) = uVar24;
    *(undefined8 *)((iVar32 * 0x10 + 4) * 8 + 0x8000) = uVar10;
    *(undefined8 *)((iVar32 * 0x10 + 5) * 8 + 0x8000) = uVar12;
    *(undefined1 **)((iVar32 * 0x10 + 6) * 8 + 0x8000) = puVar13;
    *(undefined8 *)((iVar32 * 0x10 + 7) * 8 + 0x8000) = uVar16;
    *(undefined8 *)((iVar32 * 0x10 + 8) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar32 * 0x10 + 9) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 10) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 0xb) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 0xc) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xd) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar32 * 0x10 + 0xe) * 8 + 0x8000) = uVar22;
    *(undefined8 *)((iVar32 * 0x10 + 0xf) * 8 + 0x8000) = uVar23;
  }
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  uVar22 = 0;
  uVar23 = 0;
  iVar32 = iVar32 + 1;
  uVar27 = (longlong)uVar2 >> 0x3f;
  uVar24 = (uVar2 ^ uVar27) - uVar27;
  if (-1 < (longlong)uVar24) {
    return uVar24;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar6 = uVar5;
  uVar9 = uVar8;
  uVar11 = uVar28;
  uVar10 = uVar7;
  uVar12 = uVar30;
  (*pcVar1)();
  puVar13 = (undefined1 *)((longlong)register0x00000070 + -0x500);
  if (!(bool)uVar31) {
    *(ulonglong *)(iVar32 * 0x80 + 0x8000) = uVar24;
    *(ulonglong *)((iVar32 * 0x10 + 1) * 8 + 0x8000) = uVar27;
    *(undefined8 *)((iVar32 * 0x10 + 2) * 8 + 0x8000) = uVar5;
    *(undefined8 *)((iVar32 * 0x10 + 3) * 8 + 0x8000) = uVar8;
    *(undefined8 *)((iVar32 * 0x10 + 4) * 8 + 0x8000) = uVar28;
    *(undefined8 *)((iVar32 * 0x10 + 5) * 8 + 0x8000) = uVar7;
    *(undefined1 **)((iVar32 * 0x10 + 6) * 8 + 0x8000) = puVar14;
    *(undefined8 *)((iVar32 * 0x10 + 7) * 8 + 0x8000) = uVar30;
    *(undefined8 *)((iVar32 * 0x10 + 8) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar32 * 0x10 + 9) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 10) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 0xb) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 0xc) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xd) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar32 * 0x10 + 0xe) * 8 + 0x8000) = uVar22;
    *(undefined8 *)((iVar32 * 0x10 + 0xf) * 8 + 0x8000) = uVar23;
  }
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  uVar22 = 0;
  uVar23 = 0;
  iVar32 = iVar32 + 1;
  uVar24 = (ulonglong)((int)uVar2 >> 0x1f);
  lVar25 = (uVar2 ^ uVar24) - uVar24;
  uVar26 = (uint)lVar25;
  if (uVar26 < 0x80000000) {
    return (longlong)(int)uVar26;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar28 = uVar6;
  uVar5 = uVar9;
  (*pcVar1)();
  if (!(bool)uVar31) {
    *(longlong *)(iVar32 * 0x80 + 0x8000) = lVar25;
    *(ulonglong *)((iVar32 * 0x10 + 1) * 8 + 0x8000) = uVar24;
    *(undefined8 *)((iVar32 * 0x10 + 2) * 8 + 0x8000) = uVar6;
    *(undefined8 *)((iVar32 * 0x10 + 3) * 8 + 0x8000) = uVar9;
    *(undefined8 *)((iVar32 * 0x10 + 4) * 8 + 0x8000) = uVar11;
    *(undefined8 *)((iVar32 * 0x10 + 5) * 8 + 0x8000) = uVar10;
    *(undefined1 **)((iVar32 * 0x10 + 6) * 8 + 0x8000) = puVar15;
    *(undefined8 *)((iVar32 * 0x10 + 7) * 8 + 0x8000) = uVar12;
    *(undefined8 *)((iVar32 * 0x10 + 8) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar32 * 0x10 + 9) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 10) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 0xb) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 0xc) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xd) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar32 * 0x10 + 0xe) * 8 + 0x8000) = uVar22;
    *(undefined8 *)((iVar32 * 0x10 + 0xf) * 8 + 0x8000) = uVar23;
  }
  FUN_0047f768(uVar2,uVar4,uVar28,uVar5,puVar13 + 0x7ef);
  return *(ulonglong *)(puVar13 + 0x7ef);
}

