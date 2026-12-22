
undefined8 sqlite3OpenTempDatabase(long *param_1)

{
  undefined8 *puVar1;
  undefined8 uVar2;
  int iVar3;
  undefined8 uVar4;
  long in_FS_OFFSET;
  undefined8 *local_18;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  puVar1 = (undefined8 *)*param_1;
  if ((*(long *)(puVar1[4] + 0x28) == 0) && (*(char *)((long)param_1 + 0x10b) == '\0')) {
    iVar3 = sqlite3BtreeOpen(*puVar1,0,puVar1,&local_18,0,0x21e);
    if (iVar3 == 0) {
      uVar4 = local_18[1];
      uVar2 = *local_18;
      *(undefined8 **)(puVar1[4] + 0x28) = local_18;
      iVar3 = sqlite3BtreeSetPageSize_isra_0(uVar2,uVar4,*(undefined4 *)(puVar1 + 0xe),0,0);
      if (iVar3 != 7) goto LAB_00469280;
      sqlite3OomFault(puVar1);
    }
    else {
      sqlite3ErrorMsg(param_1,
                      "unable to open a temporary database file for storing temporary tables");
      *(int *)(param_1 + 3) = iVar3;
    }
    uVar4 = 1;
  }
  else {
LAB_00469280:
    uVar4 = 0;
  }
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar4;
}

