
void sqlite3SetHasNullFlag(long *param_1,undefined4 param_2,undefined4 param_3)

{
  int iVar1;
  uint uVar2;
  int iVar3;
  undefined4 *puVar4;
  undefined8 *puVar5;
  undefined1 *puVar6;
  
  iVar3 = (int)param_1[0x13];
  if (iVar3 < *(int *)((long)param_1 + 0x9c)) {
    puVar5 = (undefined8 *)(param_1[0x12] + (long)iVar3 * 0x18);
    *(int *)(param_1 + 0x13) = iVar3 + 1;
    *puVar5 = 0x46;
    *(undefined4 *)(puVar5 + 1) = param_3;
    *(undefined4 *)((long)puVar5 + 0xc) = 0;
    puVar5[2] = 0;
  }
  else {
    growOp3(param_1,0x46,0,param_3,0);
  }
  iVar3 = (int)param_1[0x13];
  if (iVar3 < *(int *)((long)param_1 + 0x9c)) {
    puVar4 = (undefined4 *)(param_1[0x12] + (long)iVar3 * 0x18);
    *(int *)(param_1 + 0x13) = iVar3 + 1;
    *puVar4 = 0x26;
    puVar4[1] = param_2;
    *(undefined8 *)(puVar4 + 2) = 0;
    *(undefined8 *)(puVar4 + 4) = 0;
  }
  else {
    iVar3 = growOp3(param_1,0x26,param_2,0,0);
  }
  iVar1 = (int)param_1[0x13];
  if (iVar1 < *(int *)((long)param_1 + 0x9c)) {
    puVar4 = (undefined4 *)(param_1[0x12] + (long)iVar1 * 0x18);
    *(int *)(param_1 + 0x13) = iVar1 + 1;
    *puVar4 = 0x5c;
    puVar4[1] = param_2;
    puVar4[2] = 0;
    puVar4[3] = param_3;
    *(undefined8 *)(puVar4 + 4) = 0;
  }
  else {
    growOp3(param_1,0x5c,param_2,0,param_3);
  }
  uVar2 = *(uint *)(param_1 + 0x13);
  if (0 < (int)uVar2) {
    *(undefined2 *)(param_1[0x12] + (ulong)uVar2 * 0x18 + -0x16) = 0x80;
  }
  if (*(char *)(*param_1 + 99) == '\0') {
    iVar1 = uVar2 - 1;
    if (-1 < iVar3) {
      iVar1 = iVar3;
    }
    puVar6 = (undefined1 *)(param_1[0x12] + (long)iVar1 * 0x18);
  }
  else {
    puVar6 = &sqlite3VdbeGetOp_dummy;
  }
  *(uint *)(puVar6 + 8) = uVar2;
  return;
}

