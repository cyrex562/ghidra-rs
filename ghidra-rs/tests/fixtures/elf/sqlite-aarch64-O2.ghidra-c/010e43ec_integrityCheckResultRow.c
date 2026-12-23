
ulong integrityCheckResultRow(long param_1)

{
  int iVar1;
  uint uVar2;
  ulong uVar3;
  undefined8 *puVar4;
  undefined4 *puVar5;
  undefined1 *puVar6;
  
  iVar1 = *(int *)(param_1 + 0x98);
  if (iVar1 < *(int *)(param_1 + 0x9c)) {
    puVar5 = (undefined4 *)(*(long *)(param_1 + 0x90) + (long)iVar1 * 0x18);
    *(int *)(param_1 + 0x98) = iVar1 + 1;
    *puVar5 = 0x52;
    *(undefined8 *)(puVar5 + 1) = 0x100000003;
    puVar5[3] = 0;
    *(undefined8 *)(puVar5 + 4) = 0;
  }
  else {
    growOp3(param_1,0x52,3,1,0);
  }
  uVar2 = *(uint *)(param_1 + 0x98);
  uVar3 = (ulong)uVar2;
  if ((int)uVar2 < *(int *)(param_1 + 0x9c)) {
    puVar4 = (undefined8 *)(*(long *)(param_1 + 0x90) + (long)(int)uVar2 * 0x18);
    *(uint *)(param_1 + 0x98) = uVar2 + 1;
    *puVar4 = 0x100000031;
    *(uint *)(puVar4 + 1) = uVar2 + 2;
    *(undefined4 *)((long)puVar4 + 0xc) = 1;
    puVar4[2] = 0;
  }
  else {
    uVar3 = growOp3(param_1,0x31,1,uVar2 + 2,1);
  }
  iVar1 = *(int *)(param_1 + 0x98);
  if (iVar1 < *(int *)(param_1 + 0x9c)) {
    puVar6 = (undefined1 *)(*(long *)(param_1 + 0x90) + (long)iVar1 * 0x18);
    *(int *)(param_1 + 0x98) = iVar1 + 1;
    *puVar6 = 0x45;
    *(undefined8 *)(puVar6 + 9) = 0;
    *(undefined8 *)(puVar6 + 1) = 0;
    *(undefined8 *)(puVar6 + 0x10) = 0;
  }
  else {
    growOp3(param_1,0x45,0,0,0);
  }
  return uVar3;
}

