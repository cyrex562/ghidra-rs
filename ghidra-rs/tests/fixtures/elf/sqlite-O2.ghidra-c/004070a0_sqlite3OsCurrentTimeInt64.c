
ulong sqlite3OsCurrentTimeInt64(int *param_1,long *param_2)

{
  uint uVar1;
  ulong uVar2;
  long in_FS_OFFSET;
  double local_18;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  if ((*param_1 < 2) || (*(code **)(param_1 + 0x22) == (code *)0x0)) {
    uVar1 = (**(code **)(param_1 + 0x1e))(param_1,&local_18);
    *param_2 = (long)(local_18 * 86400000.0);
    if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
      return (ulong)uVar1;
    }
  }
  else if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Could not recover jumptable at 0x004070df. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    uVar2 = (**(code **)(param_1 + 0x22))(param_1,param_2);
    return uVar2;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

