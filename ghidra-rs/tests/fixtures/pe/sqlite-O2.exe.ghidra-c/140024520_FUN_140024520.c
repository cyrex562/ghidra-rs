
void FUN_140024520(longlong param_1,int param_2)

{
  longlong lVar1;
  undefined8 *puVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  undefined4 uVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  undefined8 uVar10;
  uint uVar11;
  int iVar12;
  int iVar13;
  
  lVar1 = **(longlong **)(param_1 + 0x30);
  *(int *)(param_1 + 0x88) = *(int *)(param_1 + 0x88) + 1;
  *(undefined4 *)(param_1 + 0x58) = 0;
  uVar11 = *(uint *)(param_1 + 0x68);
  uVar11 = (uVar11 >> 0x18 | (uVar11 & 0xff0000) >> 8 | (uVar11 & 0xff00) << 8 | uVar11 << 0x18) + 1
  ;
  uVar11 = uVar11 >> 0x18 | (uVar11 & 0xff0000) >> 8 | (uVar11 & 0xff00) << 8 | uVar11 * 0x1000000;
  *(uint *)(param_1 + 0x68) = uVar11;
  *(int *)(param_1 + 0x6c) = param_2;
  puVar2 = (undefined8 *)**(longlong **)(param_1 + 0x30);
  *(undefined1 *)(param_1 + 0x54) = 1;
  *(undefined4 *)(param_1 + 0x48) = 0x2de218;
  iVar12 = *(int *)(param_1 + 0x4c) + *(int *)(param_1 + 0x50) + 0x5bc430;
  iVar13 = *(int *)(param_1 + 0x54) + *(int *)(param_1 + 0x4c) + iVar12 + 0x2de218;
  iVar12 = iVar12 + iVar13;
  iVar13 = iVar13 + *(int *)(param_1 + 0x5c) + iVar12;
  iVar12 = iVar12 + *(int *)(param_1 + 0x60) + iVar13;
  iVar13 = iVar13 + *(int *)(param_1 + 100) + iVar12;
  iVar12 = iVar12 + uVar11 + iVar13;
  *(int *)(param_1 + 0x70) = iVar12;
  *(int *)(param_1 + 0x74) = iVar13 + param_2 + iVar12;
  uVar6 = *(undefined8 *)(param_1 + 0x50);
  puVar2[6] = *(undefined8 *)(param_1 + 0x48);
  puVar2[7] = uVar6;
  uVar6 = *(undefined8 *)(param_1 + 0x70);
  puVar2[10] = *(undefined8 *)(param_1 + 0x68);
  puVar2[0xb] = uVar6;
  uVar3 = *(undefined4 *)(param_1 + 0x5c);
  uVar4 = *(undefined4 *)(param_1 + 0x60);
  uVar5 = *(undefined4 *)(param_1 + 100);
  *(undefined4 *)(puVar2 + 8) = *(undefined4 *)(param_1 + 0x58);
  *(undefined4 *)((longlong)puVar2 + 0x44) = uVar3;
  *(undefined4 *)(puVar2 + 9) = uVar4;
  *(undefined4 *)((longlong)puVar2 + 0x4c) = uVar5;
  if (*(char *)(param_1 + 0x3f) != '\x02') {
    (**(code **)(**(longlong **)(param_1 + 8) + 0x78))();
  }
  uVar6 = *(undefined8 *)(param_1 + 0x48);
  uVar7 = *(undefined8 *)(param_1 + 0x50);
  uVar8 = *(undefined8 *)(param_1 + 0x58);
  uVar9 = *(undefined8 *)(param_1 + 0x60);
  uVar10 = *(undefined8 *)(param_1 + 0x70);
  puVar2[4] = *(undefined8 *)(param_1 + 0x68);
  puVar2[5] = uVar10;
  puVar2[2] = uVar8;
  puVar2[3] = uVar9;
  *puVar2 = uVar6;
  puVar2[1] = uVar7;
  *(undefined4 *)(lVar1 + 0x60) = 0;
  *(undefined4 *)(lVar1 + 0x80) = 0;
  *(undefined4 *)(lVar1 + 0x68) = 0;
  *(undefined4 *)(lVar1 + 0x6c) = 0xffffffff;
  *(undefined4 *)(lVar1 + 0x70) = 0xffffffff;
  *(undefined4 *)(lVar1 + 0x74) = 0xffffffff;
  return;
}

