
int sum_all(int n,...)

{
  int iVar1;
  int iVar2;
  undefined8 in_RCX;
  int *piVar3;
  int iVar4;
  undefined8 in_RDX;
  undefined8 in_RSI;
  ulong uVar5;
  undefined8 in_R8;
  undefined8 in_R9;
  long in_FS_OFFSET;
  int iStack0000000000000008;
  va_list ap;
  int local_38 [2];
  undefined8 local_30;
  undefined8 local_28;
  undefined8 local_20;
  undefined8 local_18;
  undefined8 local_10;
  
  local_30 = in_RSI;
  local_28 = in_RDX;
  local_20 = in_RCX;
  local_18 = in_R8;
  local_10 = in_R9;
                    /* Unresolved local var: int i@[???] */
  if (n < 1) {
    iVar4 = 0;
  }
  else {
    piVar3 = &iStack0000000000000008;
    iVar2 = 0;
    iVar4 = 0;
    uVar5 = 8;
    do {
      if (0x2f < (uint)uVar5) {
        iVar4 = iVar4 + iStack0000000000000008;
        if (n != iVar2 + 1) goto LAB_004018b6;
        break;
      }
      iVar2 = iVar2 + 1;
      iVar4 = iVar4 + *(int *)((long)local_38 + uVar5);
      uVar5 = (ulong)((uint)uVar5 + 8);
    } while (n != iVar2);
  }
  goto LAB_00401896;
  while( true ) {
    iVar1 = iVar2 + 3;
    piVar3 = piVar3 + 4;
    iVar4 = iVar4 + *piVar3;
    iVar2 = iVar2 + 2;
    if (n == iVar1) break;
LAB_004018b6:
    iVar4 = iVar4 + piVar3[2];
    if (n == iVar2 + 2) break;
  }
LAB_00401896:
  if (*(long *)(in_FS_OFFSET + 0x28) != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar4;
}

