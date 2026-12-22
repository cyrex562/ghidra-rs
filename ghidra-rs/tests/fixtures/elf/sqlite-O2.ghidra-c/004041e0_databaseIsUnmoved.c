
undefined8 databaseIsUnmoved(long param_1)

{
  long lVar1;
  undefined8 uVar2;
  long in_FS_OFFSET;
  int local_14;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  local_14 = 0;
  if ((*(char *)(param_1 + 0x10) == '\0') && (*(int *)(param_1 + 0x20) != 0)) {
    lVar1 = **(long **)(param_1 + 0x48);
    if (lVar1 != 0) {
      uVar2 = (**(code **)(lVar1 + 0x50))(*(long **)(param_1 + 0x48),0x14,&local_14);
      if ((int)uVar2 != 0xc) {
        if ((int)uVar2 != 0) goto LAB_00404242;
        if (local_14 != 0) {
          uVar2 = 0x408;
          goto LAB_00404242;
        }
      }
    }
  }
  uVar2 = 0;
LAB_00404242:
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar2;
}

