
undefined8 whereIndexExprTransColumn(long param_1,char *param_2)

{
  undefined4 uVar1;
  undefined4 uVar2;
  short sVar3;
  undefined8 *puVar4;
  char cVar5;
  undefined8 uVar6;
  long lVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  undefined8 uVar10;
  undefined8 uVar11;
  undefined8 uVar12;
  
  if (((*param_2 == -0x5a) &&
      (lVar7 = *(long *)(param_1 + 0x28), *(int *)(param_2 + 0x2c) == *(int *)(lVar7 + 8))) &&
     (*(int *)(lVar7 + 0x14) == (int)*(short *)(param_2 + 0x30))) {
    if (*(long *)(lVar7 + 0x20) == 0) {
      puVar4 = (undefined8 *)sqlite3Malloc(0x58);
    }
    else {
      puVar4 = (undefined8 *)sqlite3DbMallocRawNN(*(long *)(lVar7 + 0x20),0x58);
    }
    if (puVar4 != (undefined8 *)0x0) {
      uVar6 = *(undefined8 *)(*(long *)(lVar7 + 0x18) + 0x58);
      *(undefined8 **)(*(long *)(lVar7 + 0x18) + 0x58) = puVar4;
      *puVar4 = uVar6;
      puVar4[1] = param_2;
      uVar10 = *(undefined8 *)(param_2 + 0x28);
      uVar9 = *(undefined8 *)(param_2 + 0x20);
      uVar8 = *(undefined8 *)(param_2 + 0x38);
      uVar6 = *(undefined8 *)(param_2 + 0x30);
      uVar12 = *(undefined8 *)(param_2 + 0x18);
      uVar11 = *(undefined8 *)(param_2 + 0x10);
      puVar4[10] = *(undefined8 *)(param_2 + 0x40);
      puVar4[7] = uVar10;
      puVar4[6] = uVar9;
      puVar4[9] = uVar8;
      puVar4[8] = uVar6;
      puVar4[5] = uVar12;
      puVar4[4] = uVar11;
      uVar6 = *(undefined8 *)param_2;
      puVar4[3] = *(undefined8 *)(param_2 + 8);
      puVar4[2] = uVar6;
    }
    sVar3 = *(short *)(param_2 + 0x30);
    if (((long)sVar3 < 0) || (*(short *)(*(long *)(param_2 + 0x40) + 0x36) <= sVar3)) {
      cVar5 = 'D';
    }
    else {
      cVar5 = *(char *)(*(long *)(*(long *)(param_2 + 0x40) + 8) + (long)sVar3 * 0x10 + 9);
    }
    uVar1 = *(undefined4 *)(lVar7 + 0xc);
    param_2[1] = cVar5;
    uVar2 = *(undefined4 *)(lVar7 + 0x10);
    param_2[0x40] = '\0';
    param_2[0x41] = '\0';
    param_2[0x42] = '\0';
    param_2[0x43] = '\0';
    param_2[0x44] = '\0';
    param_2[0x45] = '\0';
    param_2[0x46] = '\0';
    param_2[0x47] = '\0';
    *(undefined4 *)(param_2 + 0x2c) = uVar1;
    *(short *)(param_2 + 0x30) = (short)uVar2;
  }
  return 0;
}

