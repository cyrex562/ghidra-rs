
void returnSingleText(long *param_1,long param_2)

{
  int iVar1;
  undefined4 *puVar2;
  
  if (param_2 != 0) {
    iVar1 = (int)param_1[0x13];
    if (iVar1 < *(int *)((long)param_1 + 0x9c)) {
      puVar2 = (undefined4 *)(param_1[0x12] + (long)iVar1 * 0x18);
      *(int *)(param_1 + 0x13) = iVar1 + 1;
      *puVar2 = 0x74;
      *(undefined8 *)(puVar2 + 1) = 0x100000000;
      puVar2[3] = 0;
      *(undefined8 *)(puVar2 + 4) = 0;
    }
    else {
      iVar1 = growOp3(param_1,0x74,0,1,0);
    }
    if (*(char *)(*param_1 + 99) == '\0') {
      if (iVar1 < 0) {
        iVar1 = (int)param_1[0x13] + -1;
      }
      vdbeChangeP4Full(param_1,param_1[0x12] + (long)iVar1 * 0x18,param_2,0);
    }
    iVar1 = (int)param_1[0x13];
    if (*(int *)((long)param_1 + 0x9c) <= iVar1) {
      growOp3(param_1,0x52,1,1,0);
      return;
    }
    puVar2 = (undefined4 *)(param_1[0x12] + (long)iVar1 * 0x18);
    *(int *)(param_1 + 0x13) = iVar1 + 1;
    *puVar2 = 0x52;
    *(undefined8 *)(puVar2 + 1) = 0x100000001;
    puVar2[3] = 0;
    *(undefined8 *)(puVar2 + 4) = 0;
  }
  return;
}

