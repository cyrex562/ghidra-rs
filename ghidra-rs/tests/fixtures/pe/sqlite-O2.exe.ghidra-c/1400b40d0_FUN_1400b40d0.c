
int * FUN_1400b40d0(longlong *param_1,longlong param_2)

{
  longlong lVar1;
  undefined8 *puVar2;
  int iVar3;
  longlong lVar4;
  undefined8 *puVar5;
  int *piVar6;
  int *piVar7;
  ulonglong uVar8;
  
  lVar1 = *param_1;
  puVar2 = *(undefined8 **)(param_2 + 0x18);
  if (puVar2 != (undefined8 *)0x0) {
    lVar4 = FUN_1400d1d60((longlong)puVar2);
    uVar8 = lVar4 + 1;
    if (lVar1 == 0) {
      puVar5 = (undefined8 *)FUN_140002c10(uVar8);
    }
    else {
      puVar5 = FUN_14001cfd0(lVar1,uVar8);
    }
    if (puVar5 != (undefined8 *)0x0) {
      FUN_1400d2d90(puVar5,puVar2,uVar8);
      goto LAB_1400b4138;
    }
  }
  puVar5 = (undefined8 *)0x0;
LAB_1400b4138:
  piVar6 = (int *)FUN_14001cfd0(*param_1,0x78);
  if (piVar6 != (int *)0x0) {
    piVar6[0] = 1;
    piVar6[1] = 1;
    piVar6[0x12] = 0;
    piVar6[0x13] = 0;
    piVar6[0x14] = 0;
    piVar6[0x15] = 0;
    piVar6[2] = 0;
    piVar6[3] = 0;
    piVar6[4] = 0;
    piVar6[5] = 0;
    piVar6[6] = 0;
    piVar6[7] = 0;
    piVar6[8] = 0;
    piVar6[9] = 0;
    piVar6[10] = 0;
    piVar6[0xb] = 0;
    piVar6[0xc] = 0;
    piVar6[0xd] = 0;
    piVar6[0xe] = 0;
    piVar6[0xf] = 0;
    piVar6[0x10] = 0;
    piVar6[0x11] = 0;
    piVar6[0x16] = 0;
    piVar6[0x17] = 0;
    piVar6[0x18] = 0;
    piVar6[0x19] = 0;
    piVar6[0x1a] = 0;
    piVar6[0x1b] = 0;
    piVar6[0x1c] = 0;
    piVar6[0x1d] = 0;
    piVar6[0x13] = -1;
    piVar6[4] = 0;
    piVar6[5] = 0;
    piVar6[6] = 0;
    piVar6[7] = 0;
    lVar4 = *(longlong *)(*(longlong *)(param_2 + 8) + 0x28);
    *(undefined8 **)(piVar6 + 6) = puVar5;
    if (lVar4 != *(longlong *)(*(longlong *)(lVar1 + 0x20) + 0x38)) {
      *(longlong *)(piVar6 + 2) = lVar4;
    }
    if (*(int **)(param_2 + 0x20) == (int *)0x0) {
      return piVar6;
    }
    piVar7 = FUN_14007f310(lVar1,*(int **)(param_2 + 0x20),0);
    piVar6 = FUN_140064140(param_1,piVar6,piVar7);
    return piVar6;
  }
  if (puVar5 == (undefined8 *)0x0) {
    return (int *)0x0;
  }
  if (lVar1 != 0) {
    if (*(longlong *)(lVar1 + 0x300) != 0) {
      FUN_14001cf80(lVar1,(ulonglong)puVar5);
      return (int *)0x0;
    }
    if (puVar5 < *(undefined8 **)(lVar1 + 0x1f0)) {
      if (*(undefined8 **)(lVar1 + 0x1e0) <= puVar5) {
        *puVar5 = *(undefined8 *)(lVar1 + 0x1d8);
        *(undefined8 **)(lVar1 + 0x1d8) = puVar5;
        return (int *)0x0;
      }
      if (*(undefined8 **)(lVar1 + 0x1e8) <= puVar5) {
        *puVar5 = *(undefined8 *)(lVar1 + 0x1c8);
        *(undefined8 **)(lVar1 + 0x1c8) = puVar5;
        return (int *)0x0;
      }
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar3 = (*DAT_14011ca60)(puVar5);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(puVar5);
  return (int *)0x0;
}

