
void returnSingleText_part_0(long *param_1,undefined8 param_2)

{
  int iVar1;
  long lVar2;
  long lVar3;
  
  iVar1 = (int)param_1[0x13];
  if (iVar1 < *(int *)((long)param_1 + 0x9c)) {
    *(int *)(param_1 + 0x13) = iVar1 + 1;
    lVar3 = (long)iVar1;
    lVar2 = param_1[0x12];
    *(undefined8 *)(lVar2 + lVar3 * 0x18) = 0x74;
    *(undefined8 *)(lVar2 + 8 + lVar3 * 0x18) = 1;
    *(undefined8 *)(lVar2 + 0x10 + lVar3 * 0x18) = 0;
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
  lVar2 = (long)iVar1;
  if (iVar1 < *(int *)((long)param_1 + 0x9c)) {
    *(int *)(param_1 + 0x13) = iVar1 + 1;
    lVar3 = param_1[0x12];
    *(undefined8 *)(lVar3 + lVar2 * 0x18) = 0x100000052;
    *(undefined8 *)(lVar3 + 8 + lVar2 * 0x18) = 1;
    *(undefined8 *)(lVar3 + 0x10 + lVar2 * 0x18) = 0;
    return;
  }
  growOp3(param_1,0x52,1,1,0);
  return;
}

