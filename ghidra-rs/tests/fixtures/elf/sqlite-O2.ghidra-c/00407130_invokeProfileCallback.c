
void invokeProfileCallback(undefined8 *param_1,long param_2)

{
  long in_FS_OFFSET;
  long local_30;
  long local_28;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  sqlite3OsCurrentTimeInt64(*param_1,&local_30);
  local_28 = (local_30 - *(long *)(param_2 + 0xc0)) * 1000000;
  if ((code *)param_1[0x20] != (code *)0x0) {
    (*(code *)param_1[0x20])(param_1[0x21],*(undefined8 *)(param_2 + 0xf8));
  }
  if ((*(byte *)((long)param_1 + 0x6a) & 2) != 0) {
    (*(code *)param_1[0x1e])(2,param_1[0x1f],param_2,&local_28);
  }
  *(undefined8 *)(param_2 + 0xc0) = 0;
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

