
void walIndexWriteHdr(long param_1)

{
  undefined8 *puVar1;
  undefined8 uVar2;
  int iVar3;
  int iVar4;
  int *piVar5;
  int *piVar6;
  
  iVar4 = 0;
  puVar1 = (undefined8 *)**(long **)(param_1 + 0x30);
  *(undefined1 *)(param_1 + 0x54) = 1;
  iVar3 = 0;
  *(undefined4 *)(param_1 + 0x48) = 0x2de218;
  piVar5 = (int *)(param_1 + 0x48);
  do {
    piVar6 = piVar5 + 2;
    iVar4 = iVar4 + *piVar5 + iVar3;
    iVar3 = iVar3 + piVar5[1] + iVar4;
    piVar5 = piVar6;
  } while ((int *)(param_1 + 0x70) != piVar6);
  uVar2 = *(undefined8 *)(param_1 + 0x50);
  *(int *)(param_1 + 0x70) = iVar4;
  *(int *)(param_1 + 0x74) = iVar3;
  puVar1[6] = *(undefined8 *)(param_1 + 0x48);
  puVar1[7] = uVar2;
  uVar2 = *(undefined8 *)(param_1 + 0x60);
  puVar1[8] = *(undefined8 *)(param_1 + 0x58);
  puVar1[9] = uVar2;
  uVar2 = *(undefined8 *)(param_1 + 0x70);
  puVar1[10] = *(undefined8 *)(param_1 + 0x68);
  puVar1[0xb] = uVar2;
  if (*(char *)(param_1 + 0x3f) != '\x02') {
    (**(code **)(**(long **)(param_1 + 8) + 0x78))();
  }
  uVar2 = *(undefined8 *)(param_1 + 0x50);
  *puVar1 = *(undefined8 *)(param_1 + 0x48);
  puVar1[1] = uVar2;
  uVar2 = *(undefined8 *)(param_1 + 0x60);
  puVar1[2] = *(undefined8 *)(param_1 + 0x58);
  puVar1[3] = uVar2;
  uVar2 = *(undefined8 *)(param_1 + 0x70);
  puVar1[4] = *(undefined8 *)(param_1 + 0x68);
  puVar1[5] = uVar2;
  return;
}

