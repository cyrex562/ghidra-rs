
ulong btreeRestoreCursorPosition(char *param_1)

{
  int iVar1;
  ulong uVar2;
  long in_FS_OFFSET;
  int local_14;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  local_14 = 0;
  if (*param_1 == '\x04') {
    uVar2 = (ulong)*(uint *)(param_1 + 4);
  }
  else {
    *param_1 = '\x01';
    if (DAT_004d92f0 != (code *)0x0) {
      iVar1 = (*DAT_004d92f0)(0x19a);
      uVar2 = 10;
      if (iVar1 != 0) goto LAB_0045498d;
    }
    uVar2 = btreeMoveto(param_1,*(undefined8 *)(param_1 + 0x18),*(undefined8 *)(param_1 + 0x48),0,
                        &local_14);
    if ((int)uVar2 == 0) {
      sqlite3_free(*(undefined8 *)(param_1 + 0x18));
      uVar2 = uVar2 & 0xffffffff;
      param_1[0x18] = '\0';
      param_1[0x19] = '\0';
      param_1[0x1a] = '\0';
      param_1[0x1b] = '\0';
      param_1[0x1c] = '\0';
      param_1[0x1d] = '\0';
      param_1[0x1e] = '\0';
      param_1[0x1f] = '\0';
      if (local_14 == 0) {
        if (*(int *)(param_1 + 4) == 0) goto LAB_0045498d;
      }
      else {
        *(int *)(param_1 + 4) = local_14;
      }
      if (*param_1 == '\0') {
        *param_1 = '\x02';
      }
    }
  }
LAB_0045498d:
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar2;
}

