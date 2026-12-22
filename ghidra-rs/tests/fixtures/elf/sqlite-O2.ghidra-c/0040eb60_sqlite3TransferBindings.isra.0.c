
void sqlite3TransferBindings_isra_0(long param_1,long param_2)

{
  short sVar1;
  undefined8 uVar2;
  undefined8 *puVar3;
  undefined8 *puVar4;
  long lVar5;
  int iVar6;
  
  if (*(short *)(param_1 + 0x20) < 1) {
    return;
  }
  iVar6 = 0;
  lVar5 = 0;
  do {
    puVar3 = (undefined8 *)(*(long *)(param_2 + 0x88) + lVar5);
    puVar4 = (undefined8 *)(*(long *)(param_1 + 0x88) + lVar5);
    if (((*(byte *)((long)puVar3 + 9) & 0x24) != 0) || (*(int *)(puVar3 + 4) != 0)) {
      vdbeMemClear(puVar3);
    }
    uVar2 = puVar4[1];
    iVar6 = iVar6 + 1;
    lVar5 = lVar5 + 0x38;
    *puVar3 = *puVar4;
    puVar3[1] = uVar2;
    uVar2 = puVar4[3];
    puVar3[2] = puVar4[2];
    puVar3[3] = uVar2;
    uVar2 = puVar4[5];
    puVar3[4] = puVar4[4];
    puVar3[5] = uVar2;
    puVar3[6] = puVar4[6];
    *(undefined2 *)(puVar4 + 1) = 1;
    sVar1 = *(short *)(param_1 + 0x20);
    *(undefined4 *)(puVar4 + 4) = 0;
  } while (iVar6 < sVar1);
  return;
}

