
/* WARNING: Removing unreachable block (ram,0x0047f694) */
/* WARNING: Removing unreachable block (ram,0x0047f740) */
/* WARNING: Removing unreachable block (ram,0x0047f6c8) */

ulonglong __absvti2(ulonglong param_1,longlong param_2,undefined8 param_3,undefined8 param_4,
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
  undefined8 uVar9;
  undefined1 *puVar10;
  undefined1 *puVar11;
  undefined1 *puVar12;
  undefined8 in_o7;
  undefined8 uVar13;
  undefined8 uVar14;
  undefined8 uVar15;
  undefined8 uVar16;
  undefined8 uVar17;
  undefined8 uVar18;
  undefined8 uVar19;
  undefined8 uVar20;
  undefined8 uVar21;
  ulonglong uVar22;
  longlong lVar23;
  uint uVar24;
  ulonglong uVar25;
  undefined1 uVar26;
  int in_CWP;
  int iVar27;
  
  puVar10 = (undefined1 *)((longlong)register0x00000070 + -0x80);
  uVar26 = true;
  uVar15 = 0;
  uVar16 = 0;
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  iVar27 = in_CWP + 1;
  uVar22 = -(param_1 + (param_2 != 0));
  uVar25 = param_1;
  if ((longlong)param_1 < 0) {
    uVar25 = uVar22;
  }
  if (-1 < (longlong)uVar25) {
    return uVar25;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar2 = param_1;
  lVar3 = param_2;
  uVar5 = param_5;
  uVar7 = param_6;
  uVar13 = in_o7;
  (*pcVar1)();
  puVar11 = (undefined1 *)((longlong)register0x00000070 + -0x100);
  if (!(bool)uVar26) {
    puVar12 = (undefined1 *)register0x00000070;
    *(ulonglong *)(iVar27 * 0x80 + 0x8000) = param_1;
    *(longlong *)((iVar27 * 0x10 + 1) * 8 + 0x8000) = param_2;
    *(ulonglong *)((iVar27 * 0x10 + 2) * 8 + 0x8000) = uVar25;
    *(ulonglong *)((iVar27 * 0x10 + 3) * 8 + 0x8000) = uVar22;
    *(undefined8 *)((iVar27 * 0x10 + 4) * 8 + 0x8000) = param_5;
    *(undefined8 *)((iVar27 * 0x10 + 5) * 8 + 0x8000) = param_6;
    *(undefined1 **)((iVar27 * 0x10 + 6) * 8 + 0x8000) = puVar12;
    *(undefined8 *)((iVar27 * 0x10 + 7) * 8 + 0x8000) = in_o7;
    *(undefined8 *)((iVar27 * 0x10 + 8) * 8 + 0x8000) = uVar15;
    *(undefined8 *)((iVar27 * 0x10 + 9) * 8 + 0x8000) = uVar16;
    *(undefined8 *)((iVar27 * 0x10 + 10) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar27 * 0x10 + 0xb) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar27 * 0x10 + 0xc) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar27 * 0x10 + 0xd) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar27 * 0x10 + 0xe) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar27 * 0x10 + 0xf) * 8 + 0x8000) = uVar21;
  }
  uVar15 = 0;
  uVar16 = 0;
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  iVar27 = iVar27 + 1;
  uVar25 = (longlong)uVar2 >> 0x3f;
  uVar22 = (uVar2 ^ uVar25) - uVar25;
  if (-1 < (longlong)uVar22) {
    return uVar22;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar4 = param_3;
  uVar6 = param_4;
  uVar8 = uVar5;
  uVar9 = uVar7;
  uVar14 = uVar13;
  (*pcVar1)();
  puVar12 = (undefined1 *)((longlong)register0x00000070 + -0x180);
  if (!(bool)uVar26) {
    *(ulonglong *)(iVar27 * 0x80 + 0x8000) = uVar22;
    *(ulonglong *)((iVar27 * 0x10 + 1) * 8 + 0x8000) = uVar25;
    *(undefined8 *)((iVar27 * 0x10 + 2) * 8 + 0x8000) = param_3;
    *(undefined8 *)((iVar27 * 0x10 + 3) * 8 + 0x8000) = param_4;
    *(undefined8 *)((iVar27 * 0x10 + 4) * 8 + 0x8000) = uVar5;
    *(undefined8 *)((iVar27 * 0x10 + 5) * 8 + 0x8000) = uVar7;
    *(undefined1 **)((iVar27 * 0x10 + 6) * 8 + 0x8000) = puVar10;
    *(undefined8 *)((iVar27 * 0x10 + 7) * 8 + 0x8000) = uVar13;
    *(undefined8 *)((iVar27 * 0x10 + 8) * 8 + 0x8000) = uVar15;
    *(undefined8 *)((iVar27 * 0x10 + 9) * 8 + 0x8000) = uVar16;
    *(undefined8 *)((iVar27 * 0x10 + 10) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar27 * 0x10 + 0xb) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar27 * 0x10 + 0xc) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar27 * 0x10 + 0xd) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar27 * 0x10 + 0xe) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar27 * 0x10 + 0xf) * 8 + 0x8000) = uVar21;
  }
  uVar15 = 0;
  uVar16 = 0;
  uVar17 = 0;
  uVar18 = 0;
  uVar19 = 0;
  uVar20 = 0;
  uVar21 = 0;
  iVar27 = iVar27 + 1;
  uVar22 = (ulonglong)((int)uVar2 >> 0x1f);
  lVar23 = (uVar2 ^ uVar22) - uVar22;
  uVar24 = (uint)lVar23;
  if (uVar24 < 0x80000000) {
    return (longlong)(int)uVar24;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar5 = uVar4;
  uVar7 = uVar6;
  (*pcVar1)();
  if (!(bool)uVar26) {
    *(longlong *)(iVar27 * 0x80 + 0x8000) = lVar23;
    *(ulonglong *)((iVar27 * 0x10 + 1) * 8 + 0x8000) = uVar22;
    *(undefined8 *)((iVar27 * 0x10 + 2) * 8 + 0x8000) = uVar4;
    *(undefined8 *)((iVar27 * 0x10 + 3) * 8 + 0x8000) = uVar6;
    *(undefined8 *)((iVar27 * 0x10 + 4) * 8 + 0x8000) = uVar8;
    *(undefined8 *)((iVar27 * 0x10 + 5) * 8 + 0x8000) = uVar9;
    *(undefined1 **)((iVar27 * 0x10 + 6) * 8 + 0x8000) = puVar11;
    *(undefined8 *)((iVar27 * 0x10 + 7) * 8 + 0x8000) = uVar14;
    *(undefined8 *)((iVar27 * 0x10 + 8) * 8 + 0x8000) = uVar15;
    *(undefined8 *)((iVar27 * 0x10 + 9) * 8 + 0x8000) = uVar16;
    *(undefined8 *)((iVar27 * 0x10 + 10) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar27 * 0x10 + 0xb) * 8 + 0x8000) = uVar17;
    *(undefined8 *)((iVar27 * 0x10 + 0xc) * 8 + 0x8000) = uVar18;
    *(undefined8 *)((iVar27 * 0x10 + 0xd) * 8 + 0x8000) = uVar19;
    *(undefined8 *)((iVar27 * 0x10 + 0xe) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar27 * 0x10 + 0xf) * 8 + 0x8000) = uVar21;
  }
  FUN_0047f768(uVar2,lVar3,uVar5,uVar7,puVar12 + 0x7ef);
  return *(ulonglong *)(puVar12 + 0x7ef);
}

