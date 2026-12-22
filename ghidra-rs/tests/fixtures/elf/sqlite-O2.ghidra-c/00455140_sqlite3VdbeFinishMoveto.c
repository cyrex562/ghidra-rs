
undefined8 sqlite3VdbeFinishMoveto(long param_1)

{
  undefined8 uVar1;
  long in_FS_OFFSET;
  int local_14;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  uVar1 = sqlite3BtreeTableMoveto
                    (*(undefined8 *)(param_1 + 0x30),*(undefined8 *)(param_1 + 0x50),0,&local_14);
  if ((int)uVar1 == 0) {
    if (local_14 == 0) {
      *(undefined1 *)(param_1 + 3) = 0;
      *(undefined4 *)(param_1 + 0x20) = 0;
      uVar1 = 0;
    }
    else {
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x142fd,
                  "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
      uVar1 = 0xb;
    }
  }
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar1;
}

