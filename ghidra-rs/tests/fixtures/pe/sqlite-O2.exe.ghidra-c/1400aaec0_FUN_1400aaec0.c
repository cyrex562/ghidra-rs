
undefined8 FUN_1400aaec0(longlong param_1,char *param_2)

{
  short sVar1;
  longlong lVar2;
  longlong lVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  undefined8 uVar10;
  char cVar11;
  undefined8 *puVar12;
  
  if (((*param_2 == -0x5a) &&
      (lVar2 = *(longlong *)(param_1 + 0x28), *(int *)(param_2 + 0x2c) == *(int *)(lVar2 + 8))) &&
     (*(int *)(lVar2 + 0x14) == (int)*(short *)(param_2 + 0x30))) {
    if (*(longlong *)(lVar2 + 0x20) == 0) {
      puVar12 = (undefined8 *)FUN_140002c10(0x58);
    }
    else {
      puVar12 = FUN_14001cfd0(*(longlong *)(lVar2 + 0x20),0x58);
    }
    if (puVar12 != (undefined8 *)0x0) {
      lVar3 = *(longlong *)(lVar2 + 0x18);
      *puVar12 = *(undefined8 *)(lVar3 + 0x60);
      *(undefined8 **)(lVar3 + 0x60) = puVar12;
      puVar12[1] = param_2;
      uVar4 = *(undefined8 *)(param_2 + 8);
      uVar5 = *(undefined8 *)(param_2 + 0x10);
      uVar6 = *(undefined8 *)(param_2 + 0x18);
      uVar7 = *(undefined8 *)(param_2 + 0x20);
      uVar8 = *(undefined8 *)(param_2 + 0x28);
      uVar9 = *(undefined8 *)(param_2 + 0x30);
      uVar10 = *(undefined8 *)(param_2 + 0x38);
      puVar12[2] = *(undefined8 *)param_2;
      puVar12[3] = uVar4;
      puVar12[4] = uVar5;
      puVar12[5] = uVar6;
      puVar12[6] = uVar7;
      puVar12[7] = uVar8;
      puVar12[8] = uVar9;
      puVar12[9] = uVar10;
      puVar12[10] = *(undefined8 *)(param_2 + 0x40);
    }
    sVar1 = *(short *)(param_2 + 0x30);
    cVar11 = 'D';
    if ((-1 < (longlong)sVar1) && (sVar1 < *(short *)(*(longlong *)(param_2 + 0x40) + 0x36))) {
      cVar11 = *(char *)(*(longlong *)(*(longlong *)(param_2 + 0x40) + 8) + 0xc +
                        (longlong)sVar1 * 0x18);
    }
    param_2[1] = cVar11;
    *(undefined4 *)(param_2 + 0x2c) = *(undefined4 *)(lVar2 + 0xc);
    *(undefined2 *)(param_2 + 0x30) = *(undefined2 *)(lVar2 + 0x10);
    param_2[0x40] = '\0';
    param_2[0x41] = '\0';
    param_2[0x42] = '\0';
    param_2[0x43] = '\0';
    param_2[0x44] = '\0';
    param_2[0x45] = '\0';
    param_2[0x46] = '\0';
    param_2[0x47] = '\0';
  }
  return 0;
}

