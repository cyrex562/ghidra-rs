
/* WARNING: Removing unreachable block (ram,0x0047f6d4) */
/* WARNING: Removing unreachable block (ram,0x0047f740) */
/* WARNING: Removing unreachable block (ram,0x0047f6f0) */

longlong __absvdi2(ulonglong param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
                  undefined8 param_5,undefined8 param_6)

{
  code *pcVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  undefined1 *puVar8;
  undefined1 *puVar9;
  undefined8 in_o7;
  undefined8 uVar10;
  undefined8 uVar11;
  undefined8 uVar12;
  undefined8 uVar13;
  undefined8 uVar14;
  undefined8 uVar15;
  undefined8 uVar16;
  undefined8 uVar17;
  longlong lVar18;
  uint uVar19;
  ulonglong uVar20;
  undefined1 uVar21;
  int in_CWP;
  int iVar22;
  
  puVar8 = (undefined1 *)((longlong)register0x00000070 + -0x80);
  uVar21 = true;
  uVar11 = 0;
  uVar12 = 0;
  uVar13 = 0;
  uVar14 = 0;
  uVar15 = 0;
  uVar16 = 0;
  uVar17 = 0;
  iVar22 = in_CWP + 1;
  uVar20 = (longlong)param_1 >> 0x3f;
  lVar18 = (param_1 ^ uVar20) - uVar20;
  if (-1 < lVar18) {
    return lVar18;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar2 = param_3;
  uVar4 = param_4;
  uVar6 = param_5;
  uVar7 = param_6;
  uVar10 = in_o7;
  (*pcVar1)();
  puVar9 = (undefined1 *)((longlong)register0x00000070 + -0x100);
  if (!(bool)uVar21) {
    *(longlong *)(iVar22 * 0x80 + 0x8000) = lVar18;
    *(ulonglong *)((iVar22 * 0x10 + 1) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar22 * 0x10 + 2) * 8 + 0x8000) = param_3;
    *(undefined8 *)((iVar22 * 0x10 + 3) * 8 + 0x8000) = param_4;
    *(undefined8 *)((iVar22 * 0x10 + 4) * 8 + 0x8000) = param_5;
    *(undefined8 *)((iVar22 * 0x10 + 5) * 8 + 0x8000) = param_6;
    *(BADSPACEBASE **)((iVar22 * 0x10 + 6) * 8 + 0x8000) = register0x00000070;
    *(undefined8 *)((iVar22 * 0x10 + 7) * 8 + 0x8000) = in_o7;
    *(undefined8 *)((iVar22 * 0x10 + 8) * 8 + 0x8000) = uVar11;
    *(undefined8 *)((iVar22 * 0x10 + 9) * 8 + 0x8000) = uVar12;
    *(undefined8 *)((iVar22 * 0x10 + 10) * 8 + 0x8000) = uVar13;
    *(undefined8 *)((iVar22 * 0x10 + 0xb) * 8 + 0x8000) = uVar13;
    *(undefined8 *)((iVar22 * 0x10 + 0xc) * 8 + 0x8000) = uVar14;
    *(undefined8 *)((iVar22 * 0x10 + 0xd) * 8 + 0x8000) = uVar15;
    *(undefined8 *)((iVar22 * 0x10 + 0xe) * 8 + 0x8000) = uVar16;
    *(undefined8 *)((iVar22 * 0x10 + 0xf) * 8 + 0x8000) = uVar17;
  }
  uVar11 = 0;
  uVar12 = 0;
  uVar13 = 0;
  uVar14 = 0;
  uVar15 = 0;
  uVar16 = 0;
  uVar17 = 0;
  iVar22 = iVar22 + 1;
  uVar20 = (ulonglong)((int)param_1 >> 0x1f);
  lVar18 = (param_1 ^ uVar20) - uVar20;
  uVar19 = (uint)lVar18;
  if (uVar19 < 0x80000000) {
    return (longlong)(int)uVar19;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar3 = uVar2;
  uVar5 = uVar4;
  (*pcVar1)();
  if (!(bool)uVar21) {
    *(longlong *)(iVar22 * 0x80 + 0x8000) = lVar18;
    *(ulonglong *)((iVar22 * 0x10 + 1) * 8 + 0x8000) = uVar20;
    *(undefined8 *)((iVar22 * 0x10 + 2) * 8 + 0x8000) = uVar2;
    *(undefined8 *)((iVar22 * 0x10 + 3) * 8 + 0x8000) = uVar4;
    *(undefined8 *)((iVar22 * 0x10 + 4) * 8 + 0x8000) = uVar6;
    *(undefined8 *)((iVar22 * 0x10 + 5) * 8 + 0x8000) = uVar7;
    *(undefined1 **)((iVar22 * 0x10 + 6) * 8 + 0x8000) = puVar8;
    *(undefined8 *)((iVar22 * 0x10 + 7) * 8 + 0x8000) = uVar10;
    *(undefined8 *)((iVar22 * 0x10 + 8) * 8 + 0x8000) = uVar11;
    *(undefined8 *)((iVar22 * 0x10 + 9) * 8 + 0x8000) = uVar12;
    *(undefined8 *)((iVar22 * 0x10 + 10) * 8 + 0x8000) = uVar13;
    *(undefined8 *)((iVar22 * 0x10 + 0xb) * 8 + 0x8000) = uVar13;
    *(undefined8 *)((iVar22 * 0x10 + 0xc) * 8 + 0x8000) = uVar14;
    *(undefined8 *)((iVar22 * 0x10 + 0xd) * 8 + 0x8000) = uVar15;
    *(undefined8 *)((iVar22 * 0x10 + 0xe) * 8 + 0x8000) = uVar16;
    *(undefined8 *)((iVar22 * 0x10 + 0xf) * 8 + 0x8000) = uVar17;
  }
  FUN_0047f768(param_1,param_2,uVar3,uVar5,puVar9 + 0x7ef);
  return *(longlong *)(puVar9 + 0x7ef);
}

