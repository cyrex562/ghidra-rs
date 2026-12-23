
void first_valueStepFunc(long *param_1,undefined8 param_2,long *param_3)

{
  ushort uVar1;
  int iVar2;
  long lVar3;
  long lVar4;
  undefined8 *puVar5;
  undefined8 uVar6;
  undefined8 *puVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  
  if ((*(ushort *)(param_1[2] + 8) >> 0xd & 1) == 0) {
    lVar3 = createAggContext(param_1,0x10);
  }
  else {
    lVar3 = *(long *)(param_1[2] + 0x10);
  }
  if (lVar3 == 0) {
    return;
  }
  if (*(long *)(lVar3 + 8) != 0) {
    return;
  }
  puVar7 = (undefined8 *)*param_3;
  if (((puVar7 == (undefined8 *)0x0) || (iVar2 = sqlite3_initialize(), iVar2 != 0)) ||
     (puVar5 = (undefined8 *)sqlite3Malloc(0x38), puVar5 == (undefined8 *)0x0)) {
LAB_010f0e70:
    lVar4 = *param_1;
    *(undefined8 *)(lVar3 + 8) = 0;
    if ((*(ushort *)(lVar4 + 8) & 0x2400) == 0) {
      *(undefined2 *)(lVar4 + 8) = 1;
    }
    else {
      vdbeMemClearExternAndSetNull();
      lVar4 = *param_1;
    }
    lVar3 = *(long *)(lVar4 + 0x28);
    *(undefined4 *)((long)param_1 + 0x24) = 7;
    if ((*(char *)(lVar3 + 99) == '\0') && (*(char *)(lVar3 + 100) == '\0')) {
      *(undefined1 *)(lVar3 + 99) = 1;
      if (0 < *(int *)(lVar3 + 0xdc)) {
        *(undefined4 *)(lVar3 + 400) = 1;
      }
      *(undefined2 *)(lVar3 + 0x19c) = 0;
      *(int *)(lVar3 + 0x198) = *(int *)(lVar3 + 0x198) + 1;
      if (*(long *)(lVar3 + 0x158) != 0) {
        *(undefined4 *)(*(long *)(lVar3 + 0x158) + 0x18) = 7;
      }
    }
  }
  else {
    puVar5[6] = 0;
    puVar5[3] = 0;
    puVar5[2] = 0;
    puVar5[5] = 0;
    puVar5[4] = 0;
    puVar5[1] = 0;
    *puVar5 = 0;
    uVar9 = puVar7[1];
    uVar8 = *puVar7;
    uVar6 = puVar7[2];
    puVar5[5] = 0;
    puVar5[1] = uVar9;
    *puVar5 = uVar8;
    uVar1 = *(ushort *)(puVar5 + 1);
    puVar5[2] = uVar6;
    *(ushort *)(puVar5 + 1) = uVar1 & 0xfbff;
    if ((uVar1 & 0x12) != 0) {
      *(ushort *)(puVar5 + 1) = uVar1 & 0xe3ff | 0x1000;
      iVar2 = sqlite3VdbeMemMakeWriteable();
      if (iVar2 != 0) {
        sqlite3ValueFree();
        goto LAB_010f0e70;
      }
    }
    *(undefined8 **)(lVar3 + 8) = puVar5;
  }
  return;
}

