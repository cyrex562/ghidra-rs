
undefined8 FUN_1400aade0(longlong param_1,byte *param_2)

{
  undefined8 *puVar1;
  longlong lVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  char cVar9;
  undefined7 extraout_var;
  undefined8 *puVar10;
  uint *puVar11;
  byte *pbVar12;
  undefined8 uVar13;
  byte *pbVar14;
  ulonglong uVar15;
  
  puVar1 = *(undefined8 **)(param_1 + 0x28);
  pbVar14 = (byte *)*puVar1;
  uVar15 = (ulonglong)*(uint *)(puVar1 + 1);
  uVar13 = 0;
  pbVar12 = param_2;
  cVar9 = FUN_14007c680((longlong *)0x0,param_2,pbVar14,uVar15);
  if ((int)CONCAT71(extraout_var,cVar9) == 0) {
    if (puVar1[4] == 0) {
      puVar10 = (undefined8 *)FUN_140002c10(0x58);
    }
    else {
      pbVar12 = (byte *)0x58;
      puVar10 = FUN_14001cfd0(puVar1[4],0x58);
    }
    if (puVar10 != (undefined8 *)0x0) {
      lVar2 = puVar1[3];
      pbVar12 = *(byte **)(lVar2 + 0x60);
      *puVar10 = pbVar12;
      *(undefined8 **)(lVar2 + 0x60) = puVar10;
      puVar10[1] = param_2;
      uVar13 = *(undefined8 *)(param_2 + 8);
      uVar3 = *(undefined8 *)(param_2 + 0x10);
      uVar4 = *(undefined8 *)(param_2 + 0x18);
      uVar5 = *(undefined8 *)(param_2 + 0x20);
      uVar6 = *(undefined8 *)(param_2 + 0x28);
      uVar7 = *(undefined8 *)(param_2 + 0x30);
      uVar8 = *(undefined8 *)(param_2 + 0x38);
      puVar10[2] = *(undefined8 *)param_2;
      puVar10[3] = uVar13;
      puVar10[4] = uVar3;
      puVar10[5] = uVar4;
      puVar10[6] = uVar5;
      puVar10[7] = uVar6;
      puVar10[8] = uVar7;
      puVar10[9] = uVar8;
      puVar10[10] = *(undefined8 *)(param_2 + 0x40);
    }
    puVar11 = FUN_14007bd30((char *)param_2,pbVar12,pbVar14,uVar15);
    param_2[1] = (byte)puVar11;
    *param_2 = 0xa6;
    *(undefined4 *)(param_2 + 0x2c) = *(undefined4 *)((longlong)puVar1 + 0xc);
    *(undefined2 *)(param_2 + 0x30) = *(undefined2 *)(puVar1 + 2);
    *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) & 0xfcfbefff;
    param_2[0x40] = 0;
    param_2[0x41] = 0;
    param_2[0x42] = 0;
    param_2[0x43] = 0;
    param_2[0x44] = 0;
    param_2[0x45] = 0;
    param_2[0x46] = 0;
    param_2[0x47] = 0;
    uVar13 = 1;
  }
  return uVar13;
}

