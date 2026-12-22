
undefined8 unixFileSize(long param_1,long *param_2)

{
  undefined8 uVar1;
  int *piVar2;
  long in_FS_OFFSET;
  undefined1 auStack_b8 [48];
  long local_88;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  uVar1 = (*(code *)PTR_fstat64_004db280)(*(undefined4 *)(param_1 + 0x18),auStack_b8);
  if ((int)uVar1 == 0) {
    if (local_88 == 1) {
      local_88 = 0;
    }
    *param_2 = local_88;
  }
  else {
    piVar2 = __errno_location();
    *(int *)(param_1 + 0x20) = *piVar2;
    uVar1 = 0x70a;
  }
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar1;
}

