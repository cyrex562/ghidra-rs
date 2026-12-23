
undefined8 whereIndexExprTransNode(long param_1,undefined8 *param_2)

{
  undefined4 uVar1;
  undefined4 uVar2;
  undefined1 uVar3;
  int iVar4;
  undefined8 uVar5;
  undefined8 *puVar6;
  undefined8 *puVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  undefined8 uVar10;
  undefined8 uVar11;
  undefined8 uVar12;
  
  puVar7 = *(undefined8 **)(param_1 + 0x28);
  iVar4 = sqlite3ExprCompare(0,param_2,*puVar7,*(undefined4 *)(puVar7 + 1));
  if (iVar4 == 0) {
    if (puVar7[4] == 0) {
      puVar6 = (undefined8 *)sqlite3Malloc(0x58);
    }
    else {
      puVar6 = (undefined8 *)sqlite3DbMallocRawNN(puVar7[4],0x58);
    }
    if (puVar6 != (undefined8 *)0x0) {
      uVar5 = *(undefined8 *)(puVar7[3] + 0x58);
      *(undefined8 **)(puVar7[3] + 0x58) = puVar6;
      *puVar6 = uVar5;
      puVar6[1] = param_2;
      uVar10 = param_2[5];
      uVar9 = param_2[4];
      uVar8 = param_2[7];
      uVar5 = param_2[6];
      uVar12 = param_2[3];
      uVar11 = param_2[2];
      puVar6[10] = param_2[8];
      puVar6[7] = uVar10;
      puVar6[6] = uVar9;
      puVar6[9] = uVar8;
      puVar6[8] = uVar5;
      puVar6[5] = uVar12;
      puVar6[4] = uVar11;
      uVar5 = *param_2;
      puVar6[3] = param_2[1];
      puVar6[2] = uVar5;
    }
    uVar3 = sqlite3ExprAffinity(param_2);
    *(undefined1 *)((long)param_2 + 1) = uVar3;
    uVar1 = *(undefined4 *)((long)puVar7 + 0xc);
    uVar2 = *(undefined4 *)(puVar7 + 2);
    *(undefined1 *)param_2 = 0xa6;
    uVar5 = 1;
    param_2[8] = 0;
    *(undefined4 *)((long)param_2 + 0x2c) = uVar1;
    *(short *)(param_2 + 6) = (short)uVar2;
    *(uint *)((long)param_2 + 4) = *(uint *)((long)param_2 + 4) & 0xfcfbefff;
  }
  else {
    uVar5 = 0;
  }
  return uVar5;
}

