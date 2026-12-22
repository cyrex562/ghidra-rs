
void datetimeFunc(undefined8 param_1)

{
  int iVar1;
  long in_FS_OFFSET;
  undefined1 auStack_b8 [8];
  undefined4 local_b0;
  undefined4 local_ac;
  undefined4 local_a8;
  undefined4 local_a4;
  undefined4 local_a0;
  double local_98;
  char local_8e;
  char local_8d;
  undefined1 local_88 [104];
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  iVar1 = isDate();
  if (iVar1 == 0) {
    if (local_8e == '\0') {
      computeYMD_part_0(auStack_b8);
    }
    if (local_8d == '\0') {
      computeHMS_part_0(auStack_b8);
    }
    sqlite3_snprintf(100,local_88,"%04d-%02d-%02d %02d:%02d:%02d",local_b0,local_ac,local_a8,
                     local_a4,local_a0,(int)local_98);
    setResultStrOrError(param_1,local_88,0xffffffff,1,0xffffffffffffffff);
  }
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

