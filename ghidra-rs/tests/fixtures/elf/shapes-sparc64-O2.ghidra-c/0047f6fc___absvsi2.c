
/* WARNING: Removing unreachable block (ram,0x0047f6fc) */
/* WARNING: Removing unreachable block (ram,0x0047f740) */
/* WARNING: Removing unreachable block (ram,0x0047f71c) */

longlong __absvsi2(ulonglong param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
                  undefined8 param_5,undefined8 param_6)

{
  code *pcVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  undefined1 *puVar4;
  undefined8 in_o7;
  undefined8 uVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  undefined8 uVar10;
  undefined8 uVar11;
  longlong lVar12;
  uint uVar13;
  ulonglong uVar14;
  bool bVar15;
  int in_CWP;
  int iVar16;
  
  puVar4 = (undefined1 *)((longlong)register0x00000070 + -0x80);
  bVar15 = true;
  uVar5 = 0;
  uVar6 = 0;
  uVar7 = 0;
  uVar8 = 0;
  uVar9 = 0;
  uVar10 = 0;
  uVar11 = 0;
  iVar16 = in_CWP + 1;
  uVar14 = (ulonglong)((int)param_1 >> 0x1f);
  lVar12 = (param_1 ^ uVar14) - uVar14;
  uVar13 = (uint)lVar12;
  if (uVar13 < 0x80000000) {
    return (longlong)(int)uVar13;
  }
  pcVar1 = (code *)sw_trap(5);
  uVar2 = param_3;
  uVar3 = param_4;
  (*pcVar1)();
  if (!bVar15) {
    *(longlong *)(iVar16 * 0x80 + 0x8000) = lVar12;
    *(ulonglong *)((iVar16 * 0x10 + 1) * 8 + 0x8000) = uVar14;
    *(undefined8 *)((iVar16 * 0x10 + 2) * 8 + 0x8000) = param_3;
    *(undefined8 *)((iVar16 * 0x10 + 3) * 8 + 0x8000) = param_4;
    *(undefined8 *)((iVar16 * 0x10 + 4) * 8 + 0x8000) = param_5;
    *(undefined8 *)((iVar16 * 0x10 + 5) * 8 + 0x8000) = param_6;
    *(BADSPACEBASE **)((iVar16 * 0x10 + 6) * 8 + 0x8000) = register0x00000070;
    *(undefined8 *)((iVar16 * 0x10 + 7) * 8 + 0x8000) = in_o7;
    *(undefined8 *)((iVar16 * 0x10 + 8) * 8 + 0x8000) = uVar5;
    *(undefined8 *)((iVar16 * 0x10 + 9) * 8 + 0x8000) = uVar6;
    *(undefined8 *)((iVar16 * 0x10 + 10) * 8 + 0x8000) = uVar7;
    *(undefined8 *)((iVar16 * 0x10 + 0xb) * 8 + 0x8000) = uVar7;
    *(undefined8 *)((iVar16 * 0x10 + 0xc) * 8 + 0x8000) = uVar8;
    *(undefined8 *)((iVar16 * 0x10 + 0xd) * 8 + 0x8000) = uVar9;
    *(undefined8 *)((iVar16 * 0x10 + 0xe) * 8 + 0x8000) = uVar10;
    *(undefined8 *)((iVar16 * 0x10 + 0xf) * 8 + 0x8000) = uVar11;
  }
  FUN_0047f768(param_1,param_2,uVar2,uVar3,puVar4 + 0x7ef);
  return *(longlong *)(puVar4 + 0x7ef);
}

