
void exprSetHeight(long param_1)

{
  int iVar1;
  uint *puVar2;
  uint uVar3;
  long lVar4;
  ulong uVar5;
  ulong uVar6;
  ulong uVar7;
  uint uVar8;
  uint *puVar9;
  uint uVar10;
  int local_4;
  
  local_4 = 0;
  if (*(long *)(param_1 + 0x10) == 0) {
LAB_010e3634:
    lVar4 = *(long *)(param_1 + 0x18);
    iVar1 = local_4;
  }
  else {
    iVar1 = *(int *)(*(long *)(param_1 + 0x10) + 0x28);
    if (0 < iVar1) {
      local_4 = iVar1;
      goto LAB_010e3634;
    }
    lVar4 = *(long *)(param_1 + 0x18);
    iVar1 = local_4;
  }
  local_4 = iVar1;
  if ((lVar4 != 0) && (local_4 = *(int *)(lVar4 + 0x28), *(int *)(lVar4 + 0x28) <= iVar1)) {
    local_4 = iVar1;
  }
  uVar3 = *(uint *)(param_1 + 4);
  puVar2 = *(uint **)(param_1 + 0x20);
  if ((uVar3 >> 0xb & 1) != 0) {
    heightOfSelect(puVar2,&local_4);
    goto LAB_010e374c;
  }
  if (puVar2 == (uint *)0x0) goto LAB_010e374c;
  uVar5 = (ulong)*puVar2;
  if (0 < (int)*puVar2) {
    uVar6 = 0;
    puVar9 = puVar2 + 2;
    do {
      iVar1 = local_4;
      if ((*(long *)puVar9 != 0) && (iVar1 = *(int *)(*(long *)puVar9 + 0x28), iVar1 <= local_4)) {
        iVar1 = local_4;
      }
      local_4 = iVar1;
      uVar6 = uVar6 + 1;
      puVar9 = puVar9 + 6;
    } while (uVar6 < uVar5);
    if (uVar5 == 1) {
      uVar7 = 0;
      uVar10 = 0;
LAB_010e3714:
      lVar4 = uVar5 - uVar7;
      puVar2 = puVar2 + uVar7 * 6 + 2;
      do {
        lVar4 = lVar4 + -1;
        uVar10 = *(uint *)(*(long *)puVar2 + 4) | uVar10;
        puVar2 = puVar2 + 6;
      } while (lVar4 != 0);
    }
    else {
      uVar8 = 0;
      uVar10 = 0;
      uVar7 = uVar5 & 0x7ffffffe;
      uVar6 = uVar5 & 0x7ffffffe;
      puVar9 = puVar2 + 8;
      do {
        uVar6 = uVar6 - 2;
        uVar8 = *(uint *)(*(long *)(puVar9 + -6) + 4) | uVar8;
        uVar10 = *(uint *)(*(long *)puVar9 + 4) | uVar10;
        puVar9 = puVar9 + 0xc;
      } while (uVar6 != 0);
      uVar10 = uVar10 | uVar8;
      if (uVar7 != uVar5) goto LAB_010e3714;
    }
    uVar3 = uVar10 & 0x200104 | uVar3;
  }
  *(uint *)(param_1 + 4) = uVar3;
LAB_010e374c:
  *(int *)(param_1 + 0x28) = local_4 + 1;
  return;
}

