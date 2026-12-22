
void dateFunc(undefined8 param_1)

{
  int iVar1;
  long in_FS_OFFSET;
  undefined1 auStack_b8 [8];
  undefined4 local_b0;
  undefined4 local_ac;
  undefined4 local_a8;
  char local_8e;
  undefined1 local_88 [104];
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  iVar1 = isDate();
  if (iVar1 == 0) {
    if (local_8e == '\0') {
      computeYMD_part_0(auStack_b8);
    }
    sqlite3_snprintf(100,local_88,&DAT_004b7ae5,local_b0,local_ac,local_a8);
    setResultStrOrError(param_1,local_88,0xffffffff,1,0xffffffffffffffff);
  }
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

