
/* WARNING: Removing unreachable block (ram,0x0023b0e0) */
/* WARNING: Removing unreachable block (ram,0x0023b104) */
/* WARNING: Removing unreachable block (ram,0x0023b144) */
/* WARNING: Removing unreachable block (ram,0x0023b0b8) */
/* WARNING: Removing unreachable block (ram,0x0023b11c) */
/* WARNING: Removing unreachable block (ram,0x0023b0f8) */
/* WARNING: Removing unreachable block (ram,0x0023b0d0) */

longlong main(longlong param_1)

{
  longlong lVar1;
  longlong lVar2;
  code *pcVar3;
  ulonglong uVar4;
  undefined8 in_o4;
  undefined8 in_o5;
  undefined8 in_o7;
  undefined8 uVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  undefined8 uVar10;
  undefined8 uVar11;
  int iVar13;
  ulonglong uVar12;
  undefined8 uVar14;
  undefined **ppuVar15;
  undefined8 uVar16;
  undefined1 uVar17;
  int in_CWP;
  int iVar18;
  
  uVar17 = 1;
  uVar5 = 0;
  uVar6 = 0;
  uVar7 = 0;
  uVar8 = 0;
  uVar9 = 0;
  uVar10 = 0;
  uVar11 = 0;
  iVar18 = in_CWP + 1;
  ppuVar15 = &_GLOBAL_OFFSET_TABLE_;
  lVar1 = param_1;
  leaf_add(param_1,2);
  lVar2 = (longlong)((int)param_1 + 4);
  fact();
  uVar16 = 0x10;
  pcVar3 = triple;
  apply(triple,param_1);
  classify();
  iVar13 = (int)(pcVar3 + param_1 + lVar2 + lVar1);
  printf("sum=%d\n",iVar13);
  uVar14 = 0x186a1;
  if (iVar13 < 0x186a1) {
    return 0;
  }
  uVar12 = (ulonglong)(pcVar3 + param_1 + lVar2 + lVar1) & 0xff;
  uVar4 = uVar12;
  die(uVar12);
  iVar13 = (int)uVar4;
  if (!(bool)uVar17) {
    *(ulonglong *)(iVar18 * 0x80 + 0x8000) = uVar12;
    *(undefined8 *)((iVar18 * 0x10 + 1) * 8 + 0x8000) = uVar14;
    *(undefined ***)((iVar18 * 0x10 + 2) * 8 + 0x8000) = ppuVar15;
    *(undefined8 *)((iVar18 * 0x10 + 3) * 8 + 0x8000) = uVar16;
    *(undefined8 *)((iVar18 * 0x10 + 4) * 8 + 0x8000) = in_o4;
    *(undefined8 *)((iVar18 * 0x10 + 5) * 8 + 0x8000) = in_o5;
    *(BADSPACEBASE **)((iVar18 * 0x10 + 6) * 8 + 0x8000) = register0x00000070;
    *(undefined8 *)((iVar18 * 0x10 + 7) * 8 + 0x8000) = in_o7;
    *(undefined8 *)((iVar18 * 0x10 + 8) * 8 + 0x8000) = uVar5;
    *(undefined8 *)((iVar18 * 0x10 + 9) * 8 + 0x8000) = uVar6;
    *(undefined8 *)((iVar18 * 0x10 + 10) * 8 + 0x8000) = uVar7;
    *(undefined8 *)((iVar18 * 0x10 + 0xb) * 8 + 0x8000) = uVar7;
    *(undefined8 *)((iVar18 * 0x10 + 0xc) * 8 + 0x8000) = uVar8;
    *(undefined8 *)((iVar18 * 0x10 + 0xd) * 8 + 0x8000) = uVar9;
    *(undefined8 *)((iVar18 * 0x10 + 0xe) * 8 + 0x8000) = uVar10;
    *(undefined8 *)((iVar18 * 0x10 + 0xf) * 8 + 0x8000) = uVar11;
  }
  return (longlong)(iVar13 * 3);
}

