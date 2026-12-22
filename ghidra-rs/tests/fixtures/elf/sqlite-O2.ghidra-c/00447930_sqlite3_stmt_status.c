
undefined4 sqlite3_stmt_status(long *param_1,int param_2,int param_3)

{
  long lVar1;
  undefined4 uVar2;
  long in_FS_OFFSET;
  undefined4 local_14;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_2 == 99) {
    lVar1 = *param_1;
    local_14 = 0;
    *(undefined4 **)(lVar1 + 0x2f8) = &local_14;
    sqlite3VdbeClearObject(lVar1,param_1);
    sqlite3DbFreeNN(lVar1,param_1);
    *(undefined8 *)(lVar1 + 0x2f8) = 0;
    uVar2 = local_14;
  }
  else {
    uVar2 = *(undefined4 *)((long)param_1 + ((long)param_2 + 0x34) * 4 + 8);
    if (param_3 != 0) {
      *(undefined4 *)((long)param_1 + ((long)param_2 + 0x34) * 4 + 8) = 0;
    }
  }
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar2;
}

