
void sqlite3_vsnprintf(int param_1,long param_2,undefined8 param_3,undefined8 param_4)

{
  long in_FS_OFFSET;
  undefined8 local_38;
  long lStack_30;
  int local_28;
  ulong local_24;
  undefined2 local_1c;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  if (0 < param_1) {
    local_1c = 0;
    local_24 = 0;
    local_38 = 0;
    lStack_30 = param_2;
    local_28 = param_1;
    sqlite3_str_vappendf(&local_38,param_3,param_4);
    *(undefined1 *)(param_2 + (local_24 >> 0x20)) = 0;
  }
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

