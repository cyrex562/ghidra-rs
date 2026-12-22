
bool sqlite3_keyword_check(undefined8 param_1,int param_2)

{
  long in_FS_OFFSET;
  bool bVar1;
  int local_14;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  bVar1 = false;
  local_14 = 0x3b;
  if (1 < param_2) {
    keywordCode_part_0_constprop_0(param_1,param_2,&local_14);
    bVar1 = local_14 != 0x3b;
  }
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return bVar1;
}

