
void sqlite3VdbeLoadString(long *param_1,undefined4 param_2,undefined8 param_3)

{
  int iVar1;
  undefined8 *puVar2;
  
  iVar1 = (int)param_1[0x13];
  if (iVar1 < *(int *)((long)param_1 + 0x9c)) {
    puVar2 = (undefined8 *)(param_1[0x12] + (long)iVar1 * 0x18);
    *(int *)(param_1 + 0x13) = iVar1 + 1;
    *puVar2 = 0x74;
    *(undefined4 *)(puVar2 + 1) = param_2;
    *(undefined4 *)((long)puVar2 + 0xc) = 0;
    puVar2[2] = 0;
  }
  else {
    iVar1 = growOp3(param_1,0x74,0,param_2,0);
  }
  if (*(char *)(*param_1 + 99) != '\0') {
    return;
  }
  if (iVar1 < 0) {
    iVar1 = (int)param_1[0x13] + -1;
  }
  vdbeChangeP4Full(param_1,param_1[0x12] + (long)iVar1 * 0x18,param_3,0);
  return;
}

