
undefined8 sqlite3ExprIsInteger(char *param_1,int *param_2)

{
  undefined8 uVar1;
  long in_FS_OFFSET;
  int local_14;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  for (; param_1 != (char *)0x0; param_1 = *(char **)(param_1 + 0x10)) {
    if ((param_1[5] & 4U) != 0) {
      *param_2 = *(int *)(param_1 + 8);
      uVar1 = 1;
      goto LAB_004049cf;
    }
    if (*param_1 == -0x54) {
      local_14 = 0;
      uVar1 = sqlite3ExprIsInteger(*(undefined8 *)(param_1 + 0x10),&local_14);
      if ((int)uVar1 != 0) {
        *param_2 = -local_14;
      }
      goto LAB_004049cf;
    }
    if (*param_1 != -0x53) break;
  }
  uVar1 = 0;
LAB_004049cf:
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar1;
}

