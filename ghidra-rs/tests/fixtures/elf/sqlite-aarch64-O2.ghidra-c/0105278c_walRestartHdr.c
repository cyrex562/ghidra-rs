
void walRestartHdr(long param_1,int param_2)

{
  int iVar1;
  int iVar2;
  uint uVar3;
  undefined8 *puVar4;
  long lVar5;
  undefined8 *puVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  undefined8 uVar10;
  undefined8 uVar11;
  
  puVar4 = (undefined8 *)(param_1 + 0x48);
  *(undefined4 *)puVar4 = 0x2de218;
  *(undefined1 *)(param_1 + 0x54) = 1;
  lVar5 = **(long **)(param_1 + 0x30);
  *(undefined4 *)(param_1 + 0x58) = 0;
  uVar11 = *puVar4;
  iVar1 = *(int *)(param_1 + 0x4c) + *(int *)(param_1 + 0x50) + 0x5bc430;
  iVar2 = *(int *)(param_1 + 0x4c) + *(int *)(param_1 + 0x54) + 0x2de218 + iVar1;
  uVar3 = (*(uint *)(param_1 + 0x68) & 0xff00ff00) >> 8 |
          (*(uint *)(param_1 + 0x68) & 0xff00ff) << 8;
  iVar1 = iVar2 + iVar1;
  uVar3 = (uVar3 >> 0x10 | uVar3 << 0x10) + 1;
  iVar2 = iVar2 + *(int *)(param_1 + 0x5c) + iVar1;
  uVar3 = (uVar3 & 0xff00ff00) >> 8 | (uVar3 & 0xff00ff) << 8;
  uVar3 = uVar3 >> 0x10 | uVar3 << 0x10;
  iVar1 = iVar1 + *(int *)(param_1 + 0x60) + iVar2;
  *(uint *)(param_1 + 0x68) = uVar3;
  *(int *)(param_1 + 0x6c) = param_2;
  iVar2 = iVar2 + *(int *)(param_1 + 100) + iVar1;
  puVar6 = (undefined8 *)**(long **)(param_1 + 0x30);
  iVar1 = iVar1 + uVar3 + iVar2;
  *(int *)(param_1 + 0x70) = iVar1;
  *(int *)(param_1 + 0x74) = iVar2 + param_2 + iVar1;
  uVar10 = *(undefined8 *)(param_1 + 0x60);
  uVar9 = *(undefined8 *)(param_1 + 0x58);
  uVar8 = *(undefined8 *)(param_1 + 0x70);
  uVar7 = *(undefined8 *)(param_1 + 0x68);
  *(int *)(param_1 + 0x88) = *(int *)(param_1 + 0x88) + 1;
  puVar6[7] = *(undefined8 *)(param_1 + 0x50);
  puVar6[6] = uVar11;
  puVar6[9] = uVar10;
  puVar6[8] = uVar9;
  puVar6[0xb] = uVar8;
  puVar6[10] = uVar7;
  if (*(char *)(param_1 + 0x3f) != '\x02') {
    (**(code **)(**(long **)(param_1 + 8) + 0x78))();
  }
  uVar9 = *(undefined8 *)(param_1 + 0x58);
  uVar8 = *(undefined8 *)(param_1 + 0x70);
  uVar7 = *(undefined8 *)(param_1 + 0x68);
  uVar11 = *(undefined8 *)(param_1 + 0x50);
  uVar10 = *puVar4;
  puVar6[3] = *(undefined8 *)(param_1 + 0x60);
  puVar6[2] = uVar9;
  puVar6[5] = uVar8;
  puVar6[4] = uVar7;
  puVar6[1] = uVar11;
  *puVar6 = uVar10;
  *(undefined4 *)(lVar5 + 0x60) = 0;
  *(undefined4 *)(lVar5 + 0x80) = 0;
  *(undefined4 *)(lVar5 + 0x68) = 0;
  *(undefined4 *)(lVar5 + 0x6c) = 0xffffffff;
  *(undefined4 *)(lVar5 + 0x70) = 0xffffffff;
  *(undefined4 *)(lVar5 + 0x74) = 0xffffffff;
  return;
}

