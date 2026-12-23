
undefined8 sqlite3_transfer_bindings(long param_1,long param_2)

{
  undefined8 *puVar1;
  undefined8 *puVar2;
  short sVar3;
  long lVar4;
  long lVar5;
  long lVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  undefined8 uVar10;
  undefined8 uVar11;
  undefined8 uVar12;
  
  if (*(short *)(param_1 + 0x20) != *(short *)(param_2 + 0x20)) {
    return 1;
  }
  if (*(int *)(param_2 + 0x11c) != 0) {
    *(ushort *)(param_2 + 0xce) = *(ushort *)(param_2 + 0xce) & 0xfffc | 1;
  }
  if (*(int *)(param_1 + 0x11c) != 0) {
    *(ushort *)(param_1 + 0xce) = *(ushort *)(param_1 + 0xce) & 0xfffc | 1;
  }
  if (0 < *(short *)(param_1 + 0x20)) {
    lVar4 = 0;
    lVar5 = 0;
    do {
      lVar6 = *(long *)(param_1 + 0x88);
      puVar2 = (undefined8 *)(*(long *)(param_2 + 0x88) + lVar4);
      if (((*(ushort *)(puVar2 + 1) & 0x2400) != 0) || (*(int *)(puVar2 + 4) != 0)) {
        vdbeMemClear(puVar2);
      }
      puVar1 = (undefined8 *)(lVar6 + lVar4);
      lVar5 = lVar5 + 1;
      uVar12 = puVar1[3];
      uVar11 = puVar1[2];
      uVar8 = puVar1[5];
      uVar7 = puVar1[4];
      uVar10 = puVar1[1];
      uVar9 = *puVar1;
      puVar2[6] = puVar1[6];
      lVar6 = lVar6 + lVar4;
      lVar4 = lVar4 + 0x38;
      puVar2[3] = uVar12;
      puVar2[2] = uVar11;
      puVar2[5] = uVar8;
      puVar2[4] = uVar7;
      puVar2[1] = uVar10;
      *puVar2 = uVar9;
      sVar3 = *(short *)(param_1 + 0x20);
      *(undefined2 *)(lVar6 + 8) = 1;
      *(undefined4 *)(lVar6 + 0x20) = 0;
    } while (lVar5 < sVar3);
  }
  return 0;
}

