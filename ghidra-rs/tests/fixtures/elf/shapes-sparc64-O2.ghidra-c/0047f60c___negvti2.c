
/* WARNING: Removing unreachable block (ram,0x0047f60c) */
/* WARNING: Removing unreachable block (ram,0x0047f740) */
/* WARNING: Removing unreachable block (ram,0x0047f650) */

ulonglong __negvti2(ulonglong param_1,ulonglong param_2,undefined8 param_3,undefined8 param_4,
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
  undefined1 *puVar11;
  undefined1 *puVar12;
  undefined1 *puVar13;
  undefined8 in_o7;
  undefined8 uVar14;
  undefined8 uVar15;
  undefined8 uVar16;
  undefined8 uVar17;
  undefined8 uVar18;
  undefined8 uVar19;
  undefined8 uVar20;
  undefined8 uVar21;
  longlong lVar22;
  uint uVar23;
  ulonglong uVar24;
  ulonglong uVar25;
  undefined8 uVar26;
  ulonglong uVar27;
  undefined8 uVar28;
  undefined1 uVar29;
  int in_CWP;
  int iVar30;
  
  puVar11 = (undefined1 *)((longlong)register0x00000070 + -0x80);
  uVar29 = true;
  uVar15 = 0;
  uVar16 = 0;
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  iVar30 = in_CWP + 1;
  uVar28 = 0x8000000000000000;
  uVar25 = param_2 | param_1 ^ 0x8000000000000000;
  if (uVar25 != 0) {
    return -(param_1 + (param_2 != 0));
  }
  pcVar1 = (code *)sw_trap(5);
  uVar24 = param_1;
  uVar3 = param_2;
  uVar7 = param_5;
  uVar9 = param_6;
  uVar5 = in_o7;
  (*pcVar1)();
  puVar12 = (undefined1 *)((longlong)register0x00000070 + -0x100);
  if (!(bool)uVar29) {
    puVar13 = (undefined1 *)register0x00000070;
    *(ulonglong *)(iVar30 * 0x80 + 0x8000) = param_1;
    *(ulonglong *)((iVar30 * 0x10 + 1) * 8 + 0x8000) = param_2;
    *(ulonglong *)((iVar30 * 0x10 + 2) * 8 + 0x8000) = uVar25;
    *(undefined8 *)((iVar30 * 0x10 + 3) * 8 + 0x8000) = uVar28;
    *(undefined8 *)((iVar30 * 0x10 + 4) * 8 + 0x8000) = param_5;
    *(undefined8 *)((iVar30 * 0x10 + 5) * 8 + 0x8000) = param_6;
    *(undefined1 **)((iVar30 * 0x10 + 6) * 8 + 0x8000) = puVar13;
    *(undefined8 *)((iVar30 * 0x10 + 7) * 8 + 0x8000) = in_o7;
    *(undefined8 *)((iVar30 * 0x10 + 8) * 8 + 0x8000) = uVar15;
    *(undefined8 *)((iVar30 * 0x10 + 9) * 8 + 0x8000) = uVar16;
    *(undefined8 *)((iVar30 * 0x10 + 10) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar30 * 0x10 + 0xb) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar30 * 0x10 + 0xc) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar30 * 0x10 + 0xd) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar30 * 0x10 + 0xe) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar30 * 0x10 + 0xf) * 8 + 0x8000) = uVar21;
  }
  uVar15 = 0;
  uVar16 = 0;
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  iVar30 = iVar30 + 1;
  uVar26 = 0x8000000000000000;
  uVar28 = 0x8000000000000000;
  if (uVar24 != 0x8000000000000000) {
    return -uVar24;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar6 = param_4;
  uVar8 = uVar7;
  uVar10 = uVar9;
  uVar14 = uVar5;
  (*pcVar1)();
  puVar13 = (undefined1 *)((longlong)register0x00000070 + -0x180);
  if (!(bool)uVar29) {
    *(undefined8 *)(iVar30 * 0x80 + 0x8000) = 0x8000000000000000;
    *(undefined8 *)((iVar30 * 0x10 + 1) * 8 + 0x8000) = uVar28;
    *(undefined8 *)((iVar30 * 0x10 + 2) * 8 + 0x8000) = uVar26;
    *(undefined8 *)((iVar30 * 0x10 + 3) * 8 + 0x8000) = param_4;
    *(undefined8 *)((iVar30 * 0x10 + 4) * 8 + 0x8000) = uVar7;
    *(undefined8 *)((iVar30 * 0x10 + 5) * 8 + 0x8000) = uVar9;
    *(undefined1 **)((iVar30 * 0x10 + 6) * 8 + 0x8000) = puVar11;
    *(undefined8 *)((iVar30 * 0x10 + 7) * 8 + 0x8000) = uVar5;
    *(undefined8 *)((iVar30 * 0x10 + 8) * 8 + 0x8000) = uVar15;
    *(undefined8 *)((iVar30 * 0x10 + 9) * 8 + 0x8000) = uVar16;
    *(undefined8 *)((iVar30 * 0x10 + 10) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar30 * 0x10 + 0xb) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar30 * 0x10 + 0xc) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar30 * 0x10 + 0xd) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar30 * 0x10 + 0xe) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar30 * 0x10 + 0xf) * 8 + 0x8000) = uVar21;
  }
  uVar15 = 0;
  uVar16 = 0;
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  iVar30 = iVar30 + 1;
  uVar25 = -(uVar24 + (uVar3 != 0));
  uVar27 = uVar24;
  if ((longlong)uVar24 < 0) {
    uVar27 = uVar25;
  }
  if (-1 < (longlong)uVar27) {
    return uVar27;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar2 = uVar24;
  uVar4 = uVar3;
  uVar28 = uVar8;
  uVar7 = uVar10;
  uVar9 = uVar14;
  (*pcVar1)();
  puVar11 = (undefined1 *)((longlong)register0x00000070 + -0x200);
  if (!(bool)uVar29) {
    *(ulonglong *)(iVar30 * 0x80 + 0x8000) = uVar24;
    *(ulonglong *)((iVar30 * 0x10 + 1) * 8 + 0x8000) = uVar3;
    *(ulonglong *)((iVar30 * 0x10 + 2) * 8 + 0x8000) = uVar27;
    *(ulonglong *)((iVar30 * 0x10 + 3) * 8 + 0x8000) = uVar25;
    *(undefined8 *)((iVar30 * 0x10 + 4) * 8 + 0x8000) = uVar8;
    *(undefined8 *)((iVar30 * 0x10 + 5) * 8 + 0x8000) = uVar10;
    *(undefined1 **)((iVar30 * 0x10 + 6) * 8 + 0x8000) = puVar12;
    *(undefined8 *)((iVar30 * 0x10 + 7) * 8 + 0x8000) = uVar14;
    *(undefined8 *)((iVar30 * 0x10 + 8) * 8 + 0x8000) = uVar15;
    *(undefined8 *)((iVar30 * 0x10 + 9) * 8 + 0x8000) = uVar16;
    *(undefined8 *)((iVar30 * 0x10 + 10) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar30 * 0x10 + 0xb) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar30 * 0x10 + 0xc) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar30 * 0x10 + 0xd) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar30 * 0x10 + 0xe) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar30 * 0x10 + 0xf) * 8 + 0x8000) = uVar21;
  }
  uVar15 = 0;
  uVar16 = 0;
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  iVar30 = iVar30 + 1;
  uVar24 = (longlong)uVar2 >> 0x3f;
  uVar25 = (uVar2 ^ uVar24) - uVar24;
  if (-1 < (longlong)uVar25) {
    return uVar25;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar5 = param_3;
  uVar26 = uVar6;
  uVar8 = uVar28;
  uVar10 = uVar7;
  uVar14 = uVar9;
  (*pcVar1)();
  puVar12 = (undefined1 *)((longlong)register0x00000070 + -0x280);
  if (!(bool)uVar29) {
    *(ulonglong *)(iVar30 * 0x80 + 0x8000) = uVar25;
    *(ulonglong *)((iVar30 * 0x10 + 1) * 8 + 0x8000) = uVar24;
    *(undefined8 *)((iVar30 * 0x10 + 2) * 8 + 0x8000) = param_3;
    *(undefined8 *)((iVar30 * 0x10 + 3) * 8 + 0x8000) = uVar6;
    *(undefined8 *)((iVar30 * 0x10 + 4) * 8 + 0x8000) = uVar28;
    *(undefined8 *)((iVar30 * 0x10 + 5) * 8 + 0x8000) = uVar7;
    *(undefined1 **)((iVar30 * 0x10 + 6) * 8 + 0x8000) = puVar13;
    *(undefined8 *)((iVar30 * 0x10 + 7) * 8 + 0x8000) = uVar9;
    *(undefined8 *)((iVar30 * 0x10 + 8) * 8 + 0x8000) = uVar15;
    *(undefined8 *)((iVar30 * 0x10 + 9) * 8 + 0x8000) = uVar16;
    *(undefined8 *)((iVar30 * 0x10 + 10) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar30 * 0x10 + 0xb) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar30 * 0x10 + 0xc) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar30 * 0x10 + 0xd) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar30 * 0x10 + 0xe) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar30 * 0x10 + 0xf) * 8 + 0x8000) = uVar21;
  }
  uVar15 = 0;
  uVar16 = 0;
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  iVar30 = iVar30 + 1;
  uVar25 = (ulonglong)((int)uVar2 >> 0x1f);
  lVar22 = (uVar2 ^ uVar25) - uVar25;
  uVar23 = (uint)lVar22;
  if (uVar23 < 0x80000000) {
    return (longlong)(int)uVar23;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar28 = uVar5;
  uVar7 = uVar26;
  (*pcVar1)();
  if (!(bool)uVar29) {
    *(longlong *)(iVar30 * 0x80 + 0x8000) = lVar22;
    *(ulonglong *)((iVar30 * 0x10 + 1) * 8 + 0x8000) = uVar25;
    *(undefined8 *)((iVar30 * 0x10 + 2) * 8 + 0x8000) = uVar5;
    *(undefined8 *)((iVar30 * 0x10 + 3) * 8 + 0x8000) = uVar26;
    *(undefined8 *)((iVar30 * 0x10 + 4) * 8 + 0x8000) = uVar8;
    *(undefined8 *)((iVar30 * 0x10 + 5) * 8 + 0x8000) = uVar10;
    *(undefined1 **)((iVar30 * 0x10 + 6) * 8 + 0x8000) = puVar11;
    *(undefined8 *)((iVar30 * 0x10 + 7) * 8 + 0x8000) = uVar14;
    *(undefined8 *)((iVar30 * 0x10 + 8) * 8 + 0x8000) = uVar15;
    *(undefined8 *)((iVar30 * 0x10 + 9) * 8 + 0x8000) = uVar16;
    *(undefined8 *)((iVar30 * 0x10 + 10) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar30 * 0x10 + 0xb) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar30 * 0x10 + 0xc) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar30 * 0x10 + 0xd) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar30 * 0x10 + 0xe) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar30 * 0x10 + 0xf) * 8 + 0x8000) = uVar21;
  }
  FUN_0047f768(uVar2,uVar4,uVar28,uVar7,puVar12 + 0x7ef);
  return *(ulonglong *)(puVar12 + 0x7ef);
}

