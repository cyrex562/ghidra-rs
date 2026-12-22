
/* WARNING: Removing unreachable block (ram,0x0047f65c) */
/* WARNING: Removing unreachable block (ram,0x0047f740) */
/* WARNING: Removing unreachable block (ram,0x0047f688) */

ulonglong __negvdi2(ulonglong param_1,longlong param_2,undefined8 param_3,undefined8 param_4,
                   undefined8 param_5,undefined8 param_6)

{
  code *pcVar1;
  ulonglong uVar2;
  longlong lVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  undefined1 *puVar9;
  undefined1 *puVar10;
  undefined1 *puVar11;
  undefined8 in_o7;
  undefined8 uVar12;
  undefined8 uVar13;
  undefined8 uVar14;
  undefined8 uVar15;
  undefined8 uVar16;
  undefined8 uVar17;
  undefined8 uVar18;
  undefined8 uVar19;
  undefined8 uVar20;
  ulonglong uVar21;
  longlong lVar22;
  uint uVar23;
  undefined8 uVar24;
  ulonglong uVar25;
  undefined8 uVar26;
  undefined1 uVar27;
  int in_CWP;
  int iVar28;
  
  puVar9 = (undefined1 *)((longlong)register0x00000070 + -0x80);
  uVar27 = true;
  uVar14 = 0;
  uVar15 = 0;
  uVar16 = 0;
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  iVar28 = in_CWP + 1;
  uVar26 = 0x8000000000000000;
  uVar24 = 0x8000000000000000;
  if (param_1 != 0x8000000000000000) {
    return -param_1;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar5 = param_4;
  uVar4 = param_5;
  uVar6 = param_6;
  uVar7 = in_o7;
  (*pcVar1)();
  puVar10 = (undefined1 *)((longlong)register0x00000070 + -0x100);
  if (!(bool)uVar27) {
    puVar11 = (undefined1 *)register0x00000070;
    *(undefined8 *)(iVar28 * 0x80 + 0x8000) = 0x8000000000000000;
    *(undefined8 *)((iVar28 * 0x10 + 1) * 8 + 0x8000) = uVar24;
    *(undefined8 *)((iVar28 * 0x10 + 2) * 8 + 0x8000) = uVar26;
    *(undefined8 *)((iVar28 * 0x10 + 3) * 8 + 0x8000) = param_4;
    *(undefined8 *)((iVar28 * 0x10 + 4) * 8 + 0x8000) = param_5;
    *(undefined8 *)((iVar28 * 0x10 + 5) * 8 + 0x8000) = param_6;
    *(undefined1 **)((iVar28 * 0x10 + 6) * 8 + 0x8000) = puVar11;
    *(undefined8 *)((iVar28 * 0x10 + 7) * 8 + 0x8000) = in_o7;
    *(undefined8 *)((iVar28 * 0x10 + 8) * 8 + 0x8000) = uVar14;
    *(undefined8 *)((iVar28 * 0x10 + 9) * 8 + 0x8000) = uVar15;
    *(undefined8 *)((iVar28 * 0x10 + 10) * 8 + 0x8000) = uVar16;
    *(undefined8 *)((iVar28 * 0x10 + 0xb) * 8 + 0x8000) = uVar16;
    *(undefined8 *)((iVar28 * 0x10 + 0xc) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar28 * 0x10 + 0xd) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar28 * 0x10 + 0xe) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar28 * 0x10 + 0xf) * 8 + 0x8000) = uVar20;
  }
  uVar14 = 0;
  uVar15 = 0;
  uVar16 = 0;
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  iVar28 = iVar28 + 1;
  uVar21 = -(param_1 + (param_2 != 0));
  uVar25 = param_1;
  if ((longlong)param_1 < 0) {
    uVar25 = uVar21;
  }
  if (-1 < (longlong)uVar25) {
    return uVar25;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar2 = param_1;
  lVar3 = param_2;
  uVar24 = uVar4;
  uVar26 = uVar6;
  uVar12 = uVar7;
  (*pcVar1)();
  puVar11 = (undefined1 *)((longlong)register0x00000070 + -0x180);
  if (!(bool)uVar27) {
    *(ulonglong *)(iVar28 * 0x80 + 0x8000) = param_1;
    *(longlong *)((iVar28 * 0x10 + 1) * 8 + 0x8000) = param_2;
    *(ulonglong *)((iVar28 * 0x10 + 2) * 8 + 0x8000) = uVar25;
    *(ulonglong *)((iVar28 * 0x10 + 3) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar28 * 0x10 + 4) * 8 + 0x8000) = uVar4;
    *(undefined8 *)((iVar28 * 0x10 + 5) * 8 + 0x8000) = uVar6;
    *(undefined1 **)((iVar28 * 0x10 + 6) * 8 + 0x8000) = puVar9;
    *(undefined8 *)((iVar28 * 0x10 + 7) * 8 + 0x8000) = uVar7;
    *(undefined8 *)((iVar28 * 0x10 + 8) * 8 + 0x8000) = uVar14;
    *(undefined8 *)((iVar28 * 0x10 + 9) * 8 + 0x8000) = uVar15;
    *(undefined8 *)((iVar28 * 0x10 + 10) * 8 + 0x8000) = uVar16;
    *(undefined8 *)((iVar28 * 0x10 + 0xb) * 8 + 0x8000) = uVar16;
    *(undefined8 *)((iVar28 * 0x10 + 0xc) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar28 * 0x10 + 0xd) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar28 * 0x10 + 0xe) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar28 * 0x10 + 0xf) * 8 + 0x8000) = uVar20;
  }
  uVar14 = 0;
  uVar15 = 0;
  uVar16 = 0;
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  iVar28 = iVar28 + 1;
  uVar25 = (longlong)uVar2 >> 0x3f;
  uVar21 = (uVar2 ^ uVar25) - uVar25;
  if (-1 < (longlong)uVar21) {
    return uVar21;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar4 = param_3;
  uVar6 = uVar5;
  uVar7 = uVar24;
  uVar8 = uVar26;
  uVar13 = uVar12;
  (*pcVar1)();
  puVar9 = (undefined1 *)((longlong)register0x00000070 + -0x200);
  if (!(bool)uVar27) {
    *(ulonglong *)(iVar28 * 0x80 + 0x8000) = uVar21;
    *(ulonglong *)((iVar28 * 0x10 + 1) * 8 + 0x8000) = uVar25;
    *(undefined8 *)((iVar28 * 0x10 + 2) * 8 + 0x8000) = param_3;
    *(undefined8 *)((iVar28 * 0x10 + 3) * 8 + 0x8000) = uVar5;
    *(undefined8 *)((iVar28 * 0x10 + 4) * 8 + 0x8000) = uVar24;
    *(undefined8 *)((iVar28 * 0x10 + 5) * 8 + 0x8000) = uVar26;
    *(undefined1 **)((iVar28 * 0x10 + 6) * 8 + 0x8000) = puVar10;
    *(undefined8 *)((iVar28 * 0x10 + 7) * 8 + 0x8000) = uVar12;
    *(undefined8 *)((iVar28 * 0x10 + 8) * 8 + 0x8000) = uVar14;
    *(undefined8 *)((iVar28 * 0x10 + 9) * 8 + 0x8000) = uVar15;
    *(undefined8 *)((iVar28 * 0x10 + 10) * 8 + 0x8000) = uVar16;
    *(undefined8 *)((iVar28 * 0x10 + 0xb) * 8 + 0x8000) = uVar16;
    *(undefined8 *)((iVar28 * 0x10 + 0xc) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar28 * 0x10 + 0xd) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar28 * 0x10 + 0xe) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar28 * 0x10 + 0xf) * 8 + 0x8000) = uVar20;
  }
  uVar14 = 0;
  uVar15 = 0;
  uVar16 = 0;
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  iVar28 = iVar28 + 1;
  uVar21 = (ulonglong)((int)uVar2 >> 0x1f);
  lVar22 = (uVar2 ^ uVar21) - uVar21;
  uVar23 = (uint)lVar22;
  if (uVar23 < 0x80000000) {
    return (longlong)(int)uVar23;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar24 = uVar4;
  uVar26 = uVar6;
  (*pcVar1)();
  if (!(bool)uVar27) {
    *(longlong *)(iVar28 * 0x80 + 0x8000) = lVar22;
    *(ulonglong *)((iVar28 * 0x10 + 1) * 8 + 0x8000) = uVar21;
    *(undefined8 *)((iVar28 * 0x10 + 2) * 8 + 0x8000) = uVar4;
    *(undefined8 *)((iVar28 * 0x10 + 3) * 8 + 0x8000) = uVar6;
    *(undefined8 *)((iVar28 * 0x10 + 4) * 8 + 0x8000) = uVar7;
    *(undefined8 *)((iVar28 * 0x10 + 5) * 8 + 0x8000) = uVar8;
    *(undefined1 **)((iVar28 * 0x10 + 6) * 8 + 0x8000) = puVar11;
    *(undefined8 *)((iVar28 * 0x10 + 7) * 8 + 0x8000) = uVar13;
    *(undefined8 *)((iVar28 * 0x10 + 8) * 8 + 0x8000) = uVar14;
    *(undefined8 *)((iVar28 * 0x10 + 9) * 8 + 0x8000) = uVar15;
    *(undefined8 *)((iVar28 * 0x10 + 10) * 8 + 0x8000) = uVar16;
    *(undefined8 *)((iVar28 * 0x10 + 0xb) * 8 + 0x8000) = uVar16;
    *(undefined8 *)((iVar28 * 0x10 + 0xc) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar28 * 0x10 + 0xd) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar28 * 0x10 + 0xe) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar28 * 0x10 + 0xf) * 8 + 0x8000) = uVar20;
  }
  FUN_0047f768(uVar2,lVar3,uVar24,uVar26,puVar9 + 0x7ef);
  return *(ulonglong *)(puVar9 + 0x7ef);
}

