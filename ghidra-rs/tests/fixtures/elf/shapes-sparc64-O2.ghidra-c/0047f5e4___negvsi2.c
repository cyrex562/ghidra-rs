
/* WARNING: Removing unreachable block (ram,0x0047f5e4) */
/* WARNING: Removing unreachable block (ram,0x0047f740) */
/* WARNING: Removing unreachable block (ram,0x0047f600) */

ulonglong __negvsi2(ulonglong param_1,ulonglong param_2,undefined8 param_3,undefined8 param_4,
                   undefined8 param_5,undefined8 param_6)

{
  code *pcVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  undefined8 uVar10;
  undefined8 uVar11;
  undefined8 uVar12;
  undefined8 uVar13;
  undefined1 *puVar14;
  undefined1 *puVar15;
  undefined1 *puVar16;
  undefined8 in_o7;
  undefined8 uVar17;
  undefined8 uVar18;
  undefined8 uVar19;
  undefined8 uVar20;
  undefined8 uVar21;
  undefined8 uVar22;
  undefined8 uVar23;
  undefined8 uVar24;
  ulonglong uVar25;
  longlong lVar26;
  uint uVar27;
  undefined8 uVar28;
  ulonglong uVar29;
  undefined8 uVar30;
  undefined1 uVar31;
  int in_CWP;
  int iVar32;
  
  puVar14 = (undefined1 *)((longlong)register0x00000070 + -0x80);
  uVar31 = true;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  uVar22 = 0;
  uVar23 = 0;
  uVar24 = 0;
  iVar32 = in_CWP + 1;
  uVar28 = 0x80000000;
  if ((int)param_1 != -0x80000000) {
    return (longlong)-(int)param_1;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar25 = param_1;
  uVar6 = param_3;
  uVar8 = param_4;
  uVar30 = param_5;
  uVar9 = param_6;
  uVar7 = in_o7;
  (*pcVar1)();
  puVar15 = (undefined1 *)((longlong)register0x00000070 + -0x100);
  if (!(bool)uVar31) {
    puVar16 = (undefined1 *)register0x00000070;
    *(ulonglong *)(iVar32 * 0x80 + 0x8000) = param_1;
    *(undefined8 *)((iVar32 * 0x10 + 1) * 8 + 0x8000) = uVar28;
    *(undefined8 *)((iVar32 * 0x10 + 2) * 8 + 0x8000) = param_3;
    *(undefined8 *)((iVar32 * 0x10 + 3) * 8 + 0x8000) = param_4;
    *(undefined8 *)((iVar32 * 0x10 + 4) * 8 + 0x8000) = param_5;
    *(undefined8 *)((iVar32 * 0x10 + 5) * 8 + 0x8000) = param_6;
    *(undefined1 **)((iVar32 * 0x10 + 6) * 8 + 0x8000) = puVar16;
    *(undefined8 *)((iVar32 * 0x10 + 7) * 8 + 0x8000) = in_o7;
    *(undefined8 *)((iVar32 * 0x10 + 8) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 9) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 10) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xb) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xc) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar32 * 0x10 + 0xd) * 8 + 0x8000) = uVar22;
    *(undefined8 *)((iVar32 * 0x10 + 0xe) * 8 + 0x8000) = uVar23;
    *(undefined8 *)((iVar32 * 0x10 + 0xf) * 8 + 0x8000) = uVar24;
  }
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  uVar22 = 0;
  uVar23 = 0;
  uVar24 = 0;
  iVar32 = iVar32 + 1;
  uVar28 = 0x8000000000000000;
  uVar29 = param_2 | uVar25 ^ 0x8000000000000000;
  if (uVar29 != 0) {
    return -(uVar25 + (param_2 != 0));
  }
  pcVar1 = (code *)sw_trap(5);
  uVar2 = uVar25;
  uVar4 = param_2;
  uVar10 = uVar30;
  uVar11 = uVar9;
  uVar13 = uVar7;
  (*pcVar1)();
  puVar16 = (undefined1 *)((longlong)register0x00000070 + -0x180);
  if (!(bool)uVar31) {
    *(ulonglong *)(iVar32 * 0x80 + 0x8000) = uVar25;
    *(ulonglong *)((iVar32 * 0x10 + 1) * 8 + 0x8000) = param_2;
    *(ulonglong *)((iVar32 * 0x10 + 2) * 8 + 0x8000) = uVar29;
    *(undefined8 *)((iVar32 * 0x10 + 3) * 8 + 0x8000) = uVar28;
    *(undefined8 *)((iVar32 * 0x10 + 4) * 8 + 0x8000) = uVar30;
    *(undefined8 *)((iVar32 * 0x10 + 5) * 8 + 0x8000) = uVar9;
    *(undefined1 **)((iVar32 * 0x10 + 6) * 8 + 0x8000) = puVar14;
    *(undefined8 *)((iVar32 * 0x10 + 7) * 8 + 0x8000) = uVar7;
    *(undefined8 *)((iVar32 * 0x10 + 8) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 9) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 10) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xb) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xc) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar32 * 0x10 + 0xd) * 8 + 0x8000) = uVar22;
    *(undefined8 *)((iVar32 * 0x10 + 0xe) * 8 + 0x8000) = uVar23;
    *(undefined8 *)((iVar32 * 0x10 + 0xf) * 8 + 0x8000) = uVar24;
  }
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  uVar22 = 0;
  uVar23 = 0;
  uVar24 = 0;
  iVar32 = iVar32 + 1;
  uVar30 = 0x8000000000000000;
  uVar28 = 0x8000000000000000;
  if (uVar2 != 0x8000000000000000) {
    return -uVar2;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar9 = uVar8;
  uVar7 = uVar10;
  uVar12 = uVar11;
  uVar17 = uVar13;
  (*pcVar1)();
  puVar14 = (undefined1 *)((longlong)register0x00000070 + -0x200);
  if (!(bool)uVar31) {
    *(undefined8 *)(iVar32 * 0x80 + 0x8000) = 0x8000000000000000;
    *(undefined8 *)((iVar32 * 0x10 + 1) * 8 + 0x8000) = uVar28;
    *(undefined8 *)((iVar32 * 0x10 + 2) * 8 + 0x8000) = uVar30;
    *(undefined8 *)((iVar32 * 0x10 + 3) * 8 + 0x8000) = uVar8;
    *(undefined8 *)((iVar32 * 0x10 + 4) * 8 + 0x8000) = uVar10;
    *(undefined8 *)((iVar32 * 0x10 + 5) * 8 + 0x8000) = uVar11;
    *(undefined1 **)((iVar32 * 0x10 + 6) * 8 + 0x8000) = puVar15;
    *(undefined8 *)((iVar32 * 0x10 + 7) * 8 + 0x8000) = uVar13;
    *(undefined8 *)((iVar32 * 0x10 + 8) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 9) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 10) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xb) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xc) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar32 * 0x10 + 0xd) * 8 + 0x8000) = uVar22;
    *(undefined8 *)((iVar32 * 0x10 + 0xe) * 8 + 0x8000) = uVar23;
    *(undefined8 *)((iVar32 * 0x10 + 0xf) * 8 + 0x8000) = uVar24;
  }
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  uVar22 = 0;
  uVar23 = 0;
  uVar24 = 0;
  iVar32 = iVar32 + 1;
  uVar25 = -(uVar2 + (uVar4 != 0));
  uVar29 = uVar2;
  if ((longlong)uVar2 < 0) {
    uVar29 = uVar25;
  }
  if (-1 < (longlong)uVar29) {
    return uVar29;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar3 = uVar2;
  uVar5 = uVar4;
  uVar28 = uVar7;
  uVar8 = uVar12;
  uVar30 = uVar17;
  (*pcVar1)();
  puVar15 = (undefined1 *)((longlong)register0x00000070 + -0x280);
  if (!(bool)uVar31) {
    *(ulonglong *)(iVar32 * 0x80 + 0x8000) = uVar2;
    *(ulonglong *)((iVar32 * 0x10 + 1) * 8 + 0x8000) = uVar4;
    *(ulonglong *)((iVar32 * 0x10 + 2) * 8 + 0x8000) = uVar29;
    *(ulonglong *)((iVar32 * 0x10 + 3) * 8 + 0x8000) = uVar25;
    *(undefined8 *)((iVar32 * 0x10 + 4) * 8 + 0x8000) = uVar7;
    *(undefined8 *)((iVar32 * 0x10 + 5) * 8 + 0x8000) = uVar12;
    *(undefined1 **)((iVar32 * 0x10 + 6) * 8 + 0x8000) = puVar16;
    *(undefined8 *)((iVar32 * 0x10 + 7) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar32 * 0x10 + 8) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 9) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 10) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xb) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xc) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar32 * 0x10 + 0xd) * 8 + 0x8000) = uVar22;
    *(undefined8 *)((iVar32 * 0x10 + 0xe) * 8 + 0x8000) = uVar23;
    *(undefined8 *)((iVar32 * 0x10 + 0xf) * 8 + 0x8000) = uVar24;
  }
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  uVar22 = 0;
  uVar23 = 0;
  uVar24 = 0;
  iVar32 = iVar32 + 1;
  uVar29 = (longlong)uVar3 >> 0x3f;
  uVar25 = (uVar3 ^ uVar29) - uVar29;
  if (-1 < (longlong)uVar25) {
    return uVar25;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar7 = uVar6;
  uVar10 = uVar9;
  uVar11 = uVar28;
  uVar13 = uVar8;
  uVar12 = uVar30;
  (*pcVar1)();
  puVar16 = (undefined1 *)((longlong)register0x00000070 + -0x300);
  if (!(bool)uVar31) {
    *(ulonglong *)(iVar32 * 0x80 + 0x8000) = uVar25;
    *(ulonglong *)((iVar32 * 0x10 + 1) * 8 + 0x8000) = uVar29;
    *(undefined8 *)((iVar32 * 0x10 + 2) * 8 + 0x8000) = uVar6;
    *(undefined8 *)((iVar32 * 0x10 + 3) * 8 + 0x8000) = uVar9;
    *(undefined8 *)((iVar32 * 0x10 + 4) * 8 + 0x8000) = uVar28;
    *(undefined8 *)((iVar32 * 0x10 + 5) * 8 + 0x8000) = uVar8;
    *(undefined1 **)((iVar32 * 0x10 + 6) * 8 + 0x8000) = puVar14;
    *(undefined8 *)((iVar32 * 0x10 + 7) * 8 + 0x8000) = uVar30;
    *(undefined8 *)((iVar32 * 0x10 + 8) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 9) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 10) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xb) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xc) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar32 * 0x10 + 0xd) * 8 + 0x8000) = uVar22;
    *(undefined8 *)((iVar32 * 0x10 + 0xe) * 8 + 0x8000) = uVar23;
    *(undefined8 *)((iVar32 * 0x10 + 0xf) * 8 + 0x8000) = uVar24;
  }
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  uVar22 = 0;
  uVar23 = 0;
  uVar24 = 0;
  iVar32 = iVar32 + 1;
  uVar25 = (ulonglong)((int)uVar3 >> 0x1f);
  lVar26 = (uVar3 ^ uVar25) - uVar25;
  uVar27 = (uint)lVar26;
  if (uVar27 < 0x80000000) {
    return (longlong)(int)uVar27;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar28 = uVar7;
  uVar6 = uVar10;
  (*pcVar1)();
  if (!(bool)uVar31) {
    *(longlong *)(iVar32 * 0x80 + 0x8000) = lVar26;
    *(ulonglong *)((iVar32 * 0x10 + 1) * 8 + 0x8000) = uVar25;
    *(undefined8 *)((iVar32 * 0x10 + 2) * 8 + 0x8000) = uVar7;
    *(undefined8 *)((iVar32 * 0x10 + 3) * 8 + 0x8000) = uVar10;
    *(undefined8 *)((iVar32 * 0x10 + 4) * 8 + 0x8000) = uVar11;
    *(undefined8 *)((iVar32 * 0x10 + 5) * 8 + 0x8000) = uVar13;
    *(undefined1 **)((iVar32 * 0x10 + 6) * 8 + 0x8000) = puVar15;
    *(undefined8 *)((iVar32 * 0x10 + 7) * 8 + 0x8000) = uVar12;
    *(undefined8 *)((iVar32 * 0x10 + 8) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar32 * 0x10 + 9) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar32 * 0x10 + 10) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xb) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar32 * 0x10 + 0xc) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar32 * 0x10 + 0xd) * 8 + 0x8000) = uVar22;
    *(undefined8 *)((iVar32 * 0x10 + 0xe) * 8 + 0x8000) = uVar23;
    *(undefined8 *)((iVar32 * 0x10 + 0xf) * 8 + 0x8000) = uVar24;
  }
  FUN_0047f768(uVar3,uVar5,uVar28,uVar6,puVar16 + 0x7ef);
  return *(ulonglong *)(puVar16 + 0x7ef);
}

