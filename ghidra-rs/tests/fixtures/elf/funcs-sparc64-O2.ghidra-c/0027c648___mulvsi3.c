
/* WARNING: Removing unreachable block (ram,0x0027c648) */
/* WARNING: Removing unreachable block (ram,0x0027c8a0) */
/* WARNING: Removing unreachable block (ram,0x0027c678) */

ulonglong __mulvsi3(ulonglong param_1,ulonglong param_2,undefined8 param_3,undefined8 param_4,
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
  undefined1 *puVar12;
  undefined1 *puVar13;
  undefined1 *puVar14;
  undefined8 in_o7;
  undefined8 uVar15;
  undefined8 uVar16;
  undefined8 uVar17;
  undefined8 uVar18;
  undefined8 uVar19;
  undefined8 uVar20;
  undefined8 uVar21;
  undefined8 uVar22;
  ulonglong uVar23;
  longlong lVar24;
  uint uVar25;
  ulonglong uVar26;
  undefined8 uVar27;
  ulonglong uVar28;
  undefined8 uVar29;
  undefined8 uVar30;
  undefined1 uVar31;
  int in_CWP;
  int iVar32;
  
  puVar12 = (undefined1 *)((longlong)register0x00000070 + -0x80);
  uVar31 = true;
  uVar16 = 0;
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  uVar22 = 0;
  iVar32 = in_CWP + 1;
  uVar23 = param_2 * param_1;
  uVar26 = uVar23 + 0x80000000;
  uVar30 = 0;
  uVar27 = 0x100000000;
  if (uVar26 < 0x100000000) {
    return uVar23;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar6 = param_5;
  uVar9 = param_6;
  uVar5 = in_o7;
  (*pcVar1)();
  puVar13 = (undefined1 *)((longlong)register0x00000070 + -0x100);
  if (!(bool)uVar31) {
    puVar14 = (undefined1 *)register0x00000070;
    *(ulonglong *)(iVar32 * 0x80 + 0x8000) = uVar23;
    *(ulonglong *)((iVar32 * 0x10 + 1) * 8 + 0x8000) = uVar26;
    *(undefined8 *)((iVar32 * 0x10 + 2) * 8 + 0x8000) = uVar27;
    *(undefined8 *)((iVar32 * 0x10 + 3) * 8 + 0x8000) = uVar30;
    *(undefined8 *)((iVar32 * 0x10 + 4) * 8 + 0x8000) = param_5;
    *(undefined8 *)((iVar32 * 0x10 + 5) * 8 + 0x8000) = param_6;
    *(undefined1 **)((iVar32 * 0x10 + 6) * 8 + 0x8000) = puVar14;
    *(undefined8 *)((iVar32 * 0x10 + 7) * 8 + 0x8000) = in_o7;
    *(undefined8 *)((iVar32 * 0x10 + 8) * 8 + 0x8000) = uVar16;
    *(undefined8 *)((iVar32 * 0x10 + 9) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar32 * 0x10 + 10) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 0xb) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 0xc) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 0xd) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xe) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar32 * 0x10 + 0xf) * 8 + 0x8000) = uVar22;
  }
  uVar16 = 0;
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  uVar22 = 0;
  iVar32 = iVar32 + 1;
  uVar23 = param_1 - param_2;
  uVar28 = uVar23 ^ param_1;
  uVar26 = uVar28 & (param_2 ^ param_1);
  if (-1 < (longlong)uVar26) {
    return uVar23;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar27 = param_4;
  uVar30 = uVar6;
  uVar7 = uVar9;
  uVar29 = uVar5;
  (*pcVar1)();
  puVar14 = (undefined1 *)((longlong)register0x00000070 + -0x180);
  if (!(bool)uVar31) {
    *(ulonglong *)(iVar32 * 0x80 + 0x8000) = uVar23;
    *(ulonglong *)((iVar32 * 0x10 + 1) * 8 + 0x8000) = uVar26;
    *(ulonglong *)((iVar32 * 0x10 + 2) * 8 + 0x8000) = uVar28;
    *(undefined8 *)((iVar32 * 0x10 + 3) * 8 + 0x8000) = param_4;
    *(undefined8 *)((iVar32 * 0x10 + 4) * 8 + 0x8000) = uVar6;
    *(undefined8 *)((iVar32 * 0x10 + 5) * 8 + 0x8000) = uVar9;
    *(undefined1 **)((iVar32 * 0x10 + 6) * 8 + 0x8000) = puVar12;
    *(undefined8 *)((iVar32 * 0x10 + 7) * 8 + 0x8000) = uVar5;
    *(undefined8 *)((iVar32 * 0x10 + 8) * 8 + 0x8000) = uVar16;
    *(undefined8 *)((iVar32 * 0x10 + 9) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar32 * 0x10 + 10) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 0xb) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 0xc) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 0xd) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xe) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar32 * 0x10 + 0xf) * 8 + 0x8000) = uVar22;
  }
  uVar16 = 0;
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  uVar22 = 0;
  iVar32 = iVar32 + 1;
  uVar28 = param_1 - param_2;
  uVar26 = param_2 ^ param_1;
  uVar23 = (uVar28 ^ param_1) & uVar26;
  if ((uint)uVar23 < 0x80000000) {
    return (longlong)(int)uVar28;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar6 = uVar27;
  uVar9 = uVar30;
  uVar5 = uVar7;
  uVar8 = uVar29;
  (*pcVar1)();
  puVar12 = (undefined1 *)((longlong)register0x00000070 + -0x200);
  if (!(bool)uVar31) {
    *(ulonglong *)(iVar32 * 0x80 + 0x8000) = uVar23;
    *(ulonglong *)((iVar32 * 0x10 + 1) * 8 + 0x8000) = uVar26;
    *(ulonglong *)((iVar32 * 0x10 + 2) * 8 + 0x8000) = uVar28;
    *(undefined8 *)((iVar32 * 0x10 + 3) * 8 + 0x8000) = uVar27;
    *(undefined8 *)((iVar32 * 0x10 + 4) * 8 + 0x8000) = uVar30;
    *(undefined8 *)((iVar32 * 0x10 + 5) * 8 + 0x8000) = uVar7;
    *(undefined1 **)((iVar32 * 0x10 + 6) * 8 + 0x8000) = puVar13;
    *(undefined8 *)((iVar32 * 0x10 + 7) * 8 + 0x8000) = uVar29;
    *(undefined8 *)((iVar32 * 0x10 + 8) * 8 + 0x8000) = uVar16;
    *(undefined8 *)((iVar32 * 0x10 + 9) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar32 * 0x10 + 10) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 0xb) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 0xc) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 0xd) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xe) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar32 * 0x10 + 0xf) * 8 + 0x8000) = uVar22;
  }
  uVar16 = 0;
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  uVar22 = 0;
  iVar32 = iVar32 + 1;
  uVar23 = param_2 + param_1;
  uVar28 = uVar23 ^ param_1;
  uVar26 = uVar28 & (uVar23 ^ param_2);
  if (-1 < (longlong)uVar26) {
    return uVar23;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar27 = uVar6;
  uVar30 = uVar9;
  uVar7 = uVar5;
  uVar29 = uVar8;
  (*pcVar1)();
  puVar13 = (undefined1 *)((longlong)register0x00000070 + -0x280);
  if (!(bool)uVar31) {
    *(ulonglong *)(iVar32 * 0x80 + 0x8000) = uVar23;
    *(ulonglong *)((iVar32 * 0x10 + 1) * 8 + 0x8000) = uVar26;
    *(ulonglong *)((iVar32 * 0x10 + 2) * 8 + 0x8000) = uVar28;
    *(undefined8 *)((iVar32 * 0x10 + 3) * 8 + 0x8000) = uVar6;
    *(undefined8 *)((iVar32 * 0x10 + 4) * 8 + 0x8000) = uVar9;
    *(undefined8 *)((iVar32 * 0x10 + 5) * 8 + 0x8000) = uVar5;
    *(undefined1 **)((iVar32 * 0x10 + 6) * 8 + 0x8000) = puVar14;
    *(undefined8 *)((iVar32 * 0x10 + 7) * 8 + 0x8000) = uVar8;
    *(undefined8 *)((iVar32 * 0x10 + 8) * 8 + 0x8000) = uVar16;
    *(undefined8 *)((iVar32 * 0x10 + 9) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar32 * 0x10 + 10) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 0xb) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 0xc) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 0xd) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xe) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar32 * 0x10 + 0xf) * 8 + 0x8000) = uVar22;
  }
  uVar16 = 0;
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  uVar22 = 0;
  iVar32 = iVar32 + 1;
  uVar28 = param_2 + param_1;
  uVar26 = uVar28 ^ param_2;
  uVar23 = (uVar28 ^ param_1) & uVar26;
  if ((uint)uVar23 < 0x80000000) {
    return (longlong)(int)uVar28;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar6 = uVar27;
  uVar9 = uVar30;
  uVar5 = uVar7;
  uVar8 = uVar29;
  (*pcVar1)();
  puVar14 = (undefined1 *)((longlong)register0x00000070 + -0x300);
  if (!(bool)uVar31) {
    *(ulonglong *)(iVar32 * 0x80 + 0x8000) = uVar23;
    *(ulonglong *)((iVar32 * 0x10 + 1) * 8 + 0x8000) = uVar26;
    *(ulonglong *)((iVar32 * 0x10 + 2) * 8 + 0x8000) = uVar28;
    *(undefined8 *)((iVar32 * 0x10 + 3) * 8 + 0x8000) = uVar27;
    *(undefined8 *)((iVar32 * 0x10 + 4) * 8 + 0x8000) = uVar30;
    *(undefined8 *)((iVar32 * 0x10 + 5) * 8 + 0x8000) = uVar7;
    *(undefined1 **)((iVar32 * 0x10 + 6) * 8 + 0x8000) = puVar12;
    *(undefined8 *)((iVar32 * 0x10 + 7) * 8 + 0x8000) = uVar29;
    *(undefined8 *)((iVar32 * 0x10 + 8) * 8 + 0x8000) = uVar16;
    *(undefined8 *)((iVar32 * 0x10 + 9) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar32 * 0x10 + 10) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 0xb) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 0xc) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 0xd) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xe) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar32 * 0x10 + 0xf) * 8 + 0x8000) = uVar22;
  }
  uVar16 = 0;
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  uVar22 = 0;
  iVar32 = iVar32 + 1;
  uVar27 = 0x80000000;
  if ((int)param_1 != -0x80000000) {
    return (longlong)-(int)param_1;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar23 = param_1;
  uVar30 = param_3;
  uVar7 = uVar6;
  uVar29 = uVar9;
  uVar10 = uVar5;
  uVar11 = uVar8;
  (*pcVar1)();
  puVar12 = (undefined1 *)((longlong)register0x00000070 + -0x380);
  if (!(bool)uVar31) {
    *(ulonglong *)(iVar32 * 0x80 + 0x8000) = param_1;
    *(undefined8 *)((iVar32 * 0x10 + 1) * 8 + 0x8000) = uVar27;
    *(undefined8 *)((iVar32 * 0x10 + 2) * 8 + 0x8000) = param_3;
    *(undefined8 *)((iVar32 * 0x10 + 3) * 8 + 0x8000) = uVar6;
    *(undefined8 *)((iVar32 * 0x10 + 4) * 8 + 0x8000) = uVar9;
    *(undefined8 *)((iVar32 * 0x10 + 5) * 8 + 0x8000) = uVar5;
    *(undefined1 **)((iVar32 * 0x10 + 6) * 8 + 0x8000) = puVar13;
    *(undefined8 *)((iVar32 * 0x10 + 7) * 8 + 0x8000) = uVar8;
    *(undefined8 *)((iVar32 * 0x10 + 8) * 8 + 0x8000) = uVar16;
    *(undefined8 *)((iVar32 * 0x10 + 9) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar32 * 0x10 + 10) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 0xb) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 0xc) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 0xd) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xe) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar32 * 0x10 + 0xf) * 8 + 0x8000) = uVar22;
  }
  uVar16 = 0;
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  uVar22 = 0;
  iVar32 = iVar32 + 1;
  uVar27 = 0x8000000000000000;
  uVar26 = param_2 | uVar23 ^ 0x8000000000000000;
  if (uVar26 != 0) {
    return -(uVar23 + (param_2 != 0));
  }
  pcVar1 = (code *)sw_trap(5);
  uVar28 = uVar23;
  uVar3 = param_2;
  uVar6 = uVar29;
  uVar9 = uVar10;
  uVar5 = uVar11;
  (*pcVar1)();
  puVar13 = (undefined1 *)((longlong)register0x00000070 + -0x400);
  if (!(bool)uVar31) {
    *(ulonglong *)(iVar32 * 0x80 + 0x8000) = uVar23;
    *(ulonglong *)((iVar32 * 0x10 + 1) * 8 + 0x8000) = param_2;
    *(ulonglong *)((iVar32 * 0x10 + 2) * 8 + 0x8000) = uVar26;
    *(undefined8 *)((iVar32 * 0x10 + 3) * 8 + 0x8000) = uVar27;
    *(undefined8 *)((iVar32 * 0x10 + 4) * 8 + 0x8000) = uVar29;
    *(undefined8 *)((iVar32 * 0x10 + 5) * 8 + 0x8000) = uVar10;
    *(undefined1 **)((iVar32 * 0x10 + 6) * 8 + 0x8000) = puVar14;
    *(undefined8 *)((iVar32 * 0x10 + 7) * 8 + 0x8000) = uVar11;
    *(undefined8 *)((iVar32 * 0x10 + 8) * 8 + 0x8000) = uVar16;
    *(undefined8 *)((iVar32 * 0x10 + 9) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar32 * 0x10 + 10) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 0xb) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 0xc) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 0xd) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xe) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar32 * 0x10 + 0xf) * 8 + 0x8000) = uVar22;
  }
  uVar16 = 0;
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  uVar22 = 0;
  iVar32 = iVar32 + 1;
  uVar29 = 0x8000000000000000;
  uVar27 = 0x8000000000000000;
  if (uVar28 != 0x8000000000000000) {
    return -uVar28;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar8 = uVar7;
  uVar10 = uVar6;
  uVar11 = uVar9;
  uVar15 = uVar5;
  (*pcVar1)();
  puVar14 = (undefined1 *)((longlong)register0x00000070 + -0x480);
  if (!(bool)uVar31) {
    *(undefined8 *)(iVar32 * 0x80 + 0x8000) = 0x8000000000000000;
    *(undefined8 *)((iVar32 * 0x10 + 1) * 8 + 0x8000) = uVar27;
    *(undefined8 *)((iVar32 * 0x10 + 2) * 8 + 0x8000) = uVar29;
    *(undefined8 *)((iVar32 * 0x10 + 3) * 8 + 0x8000) = uVar7;
    *(undefined8 *)((iVar32 * 0x10 + 4) * 8 + 0x8000) = uVar6;
    *(undefined8 *)((iVar32 * 0x10 + 5) * 8 + 0x8000) = uVar9;
    *(undefined1 **)((iVar32 * 0x10 + 6) * 8 + 0x8000) = puVar12;
    *(undefined8 *)((iVar32 * 0x10 + 7) * 8 + 0x8000) = uVar5;
    *(undefined8 *)((iVar32 * 0x10 + 8) * 8 + 0x8000) = uVar16;
    *(undefined8 *)((iVar32 * 0x10 + 9) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar32 * 0x10 + 10) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 0xb) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 0xc) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 0xd) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xe) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar32 * 0x10 + 0xf) * 8 + 0x8000) = uVar22;
  }
  uVar16 = 0;
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  uVar22 = 0;
  iVar32 = iVar32 + 1;
  uVar23 = -(uVar28 + (uVar3 != 0));
  uVar26 = uVar28;
  if ((longlong)uVar28 < 0) {
    uVar26 = uVar23;
  }
  if (-1 < (longlong)uVar26) {
    return uVar26;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar2 = uVar28;
  uVar4 = uVar3;
  uVar27 = uVar10;
  uVar6 = uVar11;
  uVar9 = uVar15;
  (*pcVar1)();
  puVar12 = (undefined1 *)((longlong)register0x00000070 + -0x500);
  if (!(bool)uVar31) {
    *(ulonglong *)(iVar32 * 0x80 + 0x8000) = uVar28;
    *(ulonglong *)((iVar32 * 0x10 + 1) * 8 + 0x8000) = uVar3;
    *(ulonglong *)((iVar32 * 0x10 + 2) * 8 + 0x8000) = uVar26;
    *(ulonglong *)((iVar32 * 0x10 + 3) * 8 + 0x8000) = uVar23;
    *(undefined8 *)((iVar32 * 0x10 + 4) * 8 + 0x8000) = uVar10;
    *(undefined8 *)((iVar32 * 0x10 + 5) * 8 + 0x8000) = uVar11;
    *(undefined1 **)((iVar32 * 0x10 + 6) * 8 + 0x8000) = puVar13;
    *(undefined8 *)((iVar32 * 0x10 + 7) * 8 + 0x8000) = uVar15;
    *(undefined8 *)((iVar32 * 0x10 + 8) * 8 + 0x8000) = uVar16;
    *(undefined8 *)((iVar32 * 0x10 + 9) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar32 * 0x10 + 10) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 0xb) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 0xc) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 0xd) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xe) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar32 * 0x10 + 0xf) * 8 + 0x8000) = uVar22;
  }
  uVar16 = 0;
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  uVar22 = 0;
  iVar32 = iVar32 + 1;
  uVar26 = (longlong)uVar2 >> 0x3f;
  uVar23 = (uVar2 ^ uVar26) - uVar26;
  if (-1 < (longlong)uVar23) {
    return uVar23;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar5 = uVar30;
  uVar7 = uVar8;
  uVar29 = uVar27;
  uVar10 = uVar6;
  uVar11 = uVar9;
  (*pcVar1)();
  puVar13 = (undefined1 *)((longlong)register0x00000070 + -0x580);
  if (!(bool)uVar31) {
    *(ulonglong *)(iVar32 * 0x80 + 0x8000) = uVar23;
    *(ulonglong *)((iVar32 * 0x10 + 1) * 8 + 0x8000) = uVar26;
    *(undefined8 *)((iVar32 * 0x10 + 2) * 8 + 0x8000) = uVar30;
    *(undefined8 *)((iVar32 * 0x10 + 3) * 8 + 0x8000) = uVar8;
    *(undefined8 *)((iVar32 * 0x10 + 4) * 8 + 0x8000) = uVar27;
    *(undefined8 *)((iVar32 * 0x10 + 5) * 8 + 0x8000) = uVar6;
    *(undefined1 **)((iVar32 * 0x10 + 6) * 8 + 0x8000) = puVar14;
    *(undefined8 *)((iVar32 * 0x10 + 7) * 8 + 0x8000) = uVar9;
    *(undefined8 *)((iVar32 * 0x10 + 8) * 8 + 0x8000) = uVar16;
    *(undefined8 *)((iVar32 * 0x10 + 9) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar32 * 0x10 + 10) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 0xb) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 0xc) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 0xd) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xe) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar32 * 0x10 + 0xf) * 8 + 0x8000) = uVar22;
  }
  uVar16 = 0;
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  uVar22 = 0;
  iVar32 = iVar32 + 1;
  uVar23 = (ulonglong)((int)uVar2 >> 0x1f);
  lVar24 = (uVar2 ^ uVar23) - uVar23;
  uVar25 = (uint)lVar24;
  if (uVar25 < 0x80000000) {
    return (longlong)(int)uVar25;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar27 = uVar5;
  uVar30 = uVar7;
  (*pcVar1)();
  if (!(bool)uVar31) {
    *(longlong *)(iVar32 * 0x80 + 0x8000) = lVar24;
    *(ulonglong *)((iVar32 * 0x10 + 1) * 8 + 0x8000) = uVar23;
    *(undefined8 *)((iVar32 * 0x10 + 2) * 8 + 0x8000) = uVar5;
    *(undefined8 *)((iVar32 * 0x10 + 3) * 8 + 0x8000) = uVar7;
    *(undefined8 *)((iVar32 * 0x10 + 4) * 8 + 0x8000) = uVar29;
    *(undefined8 *)((iVar32 * 0x10 + 5) * 8 + 0x8000) = uVar10;
    *(undefined1 **)((iVar32 * 0x10 + 6) * 8 + 0x8000) = puVar12;
    *(undefined8 *)((iVar32 * 0x10 + 7) * 8 + 0x8000) = uVar11;
    *(undefined8 *)((iVar32 * 0x10 + 8) * 8 + 0x8000) = uVar16;
    *(undefined8 *)((iVar32 * 0x10 + 9) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar32 * 0x10 + 10) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 0xb) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 0xc) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 0xd) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xe) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar32 * 0x10 + 0xf) * 8 + 0x8000) = uVar22;
  }
  FUN_0027c8c8(uVar2,uVar4,uVar27,uVar30,puVar13 + 0x7ef);
  return *(ulonglong *)(puVar13 + 0x7ef);
}

