
void pcache1Truncate(long param_1,uint param_2)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  long lVar4;
  long lVar5;
  long lVar6;
  long lVar7;
  uint uVar8;
  uint uVar9;
  long *plVar10;
  
  uVar9 = *(uint *)(param_1 + 0x2c);
  if (uVar9 < param_2) {
    return;
  }
  uVar1 = *(uint *)(param_1 + 0x3c);
  if (uVar9 - param_2 < uVar1) {
    uVar8 = 0;
    if (uVar1 != 0) {
      uVar8 = param_2 / uVar1;
    }
    uVar3 = 0;
    if (uVar1 != 0) {
      uVar3 = uVar9 / uVar1;
    }
    uVar8 = param_2 - uVar8 * uVar1;
    uVar9 = uVar9 - uVar3 * uVar1;
  }
  else {
    uVar8 = uVar1 >> 1;
    uVar9 = uVar8 - 1;
  }
  do {
    plVar10 = (long *)(*(long *)(param_1 + 0x40) + (ulong)uVar8 * 8);
    lVar4 = *plVar10;
    while (lVar4 != 0) {
      while (*(uint *)(lVar4 + 0x10) < param_2) {
        plVar10 = (long *)(lVar4 + 0x18);
        lVar4 = *plVar10;
        if (lVar4 == 0) goto LAB_010f41f8;
      }
      iVar2 = *(int *)(param_1 + 0x38);
      *plVar10 = *(long *)(lVar4 + 0x18);
      lVar5 = *(long *)(lVar4 + 0x28);
      *(int *)(param_1 + 0x38) = iVar2 + -1;
      if (lVar5 != 0) {
        lVar7 = *(long *)(lVar4 + 0x20);
        lVar6 = *(long *)(lVar4 + 0x30);
        iVar2 = *(int *)(lVar7 + 0x34);
        *(long *)(lVar6 + 0x28) = lVar5;
        *(long *)(lVar5 + 0x30) = lVar6;
        *(undefined8 *)(lVar4 + 0x28) = 0;
        *(int *)(lVar7 + 0x34) = iVar2 + -1;
      }
      pcache1FreePage();
      lVar4 = *plVar10;
    }
LAB_010f41f8:
    if (uVar8 == uVar9) {
      *(uint *)(param_1 + 0x2c) = param_2 - 1;
      return;
    }
    uVar1 = *(uint *)(param_1 + 0x3c);
    uVar3 = 0;
    if (uVar1 != 0) {
      uVar3 = (uVar8 + 1) / uVar1;
    }
    uVar8 = (uVar8 + 1) - uVar3 * uVar1;
  } while( true );
}

