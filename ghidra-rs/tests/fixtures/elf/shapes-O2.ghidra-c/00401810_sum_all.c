
int sum_all(int param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,undefined8 param_5,
           undefined8 param_6,int param_7)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  int iVar4;
  ulong uVar5;
  long in_FS_OFFSET;
  int local_38 [2];
  undefined8 local_30;
  undefined8 local_28;
  undefined8 local_20;
  undefined8 local_18;
  undefined8 local_10;
  
  local_30 = param_2;
  local_28 = param_3;
  local_20 = param_4;
  local_18 = param_5;
  local_10 = param_6;
  if (param_1 < 1) {
    iVar4 = 0;
  }
  else {
    piVar3 = &param_7;
    iVar2 = 0;
    iVar4 = 0;
    uVar5 = 8;
    do {
      if (0x2f < (uint)uVar5) {
        iVar4 = iVar4 + param_7;
        if (param_1 != iVar2 + 1) goto LAB_004018b6;
        break;
      }
      iVar2 = iVar2 + 1;
      iVar4 = iVar4 + *(int *)((long)local_38 + uVar5);
      uVar5 = (ulong)((uint)uVar5 + 8);
    } while (param_1 != iVar2);
  }
  goto LAB_00401896;
  while( true ) {
    iVar1 = iVar2 + 3;
    piVar3 = piVar3 + 4;
    iVar4 = iVar4 + *piVar3;
    iVar2 = iVar2 + 2;
    if (param_1 == iVar1) break;
LAB_004018b6:
    iVar4 = iVar4 + piVar3[2];
    if (param_1 == iVar2 + 2) break;
  }
LAB_00401896:
  if (*(long *)(in_FS_OFFSET + 0x28) != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar4;
}

