
void unicodeFunc(long *param_1,undefined8 param_2,long *param_3)

{
  long lVar1;
  int iVar2;
  long in_FS_OFFSET;
  char *local_18;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  lVar1 = *param_3;
  if (lVar1 != 0) {
    if (((~*(ushort *)(lVar1 + 8) & 0x202) == 0) && (*(char *)(lVar1 + 10) == '\x01')) {
      local_18 = *(char **)(lVar1 + 0x10);
    }
    else {
      if ((*(ushort *)(lVar1 + 8) & 1) != 0) goto LAB_00425abd;
      local_18 = (char *)valueToText(lVar1,1);
    }
    if ((local_18 != (char *)0x0) && (*local_18 != '\0')) {
      iVar2 = sqlite3Utf8Read(&local_18);
      param_1 = (long *)*param_1;
      if ((*(byte *)((long)param_1 + 9) & 0x24) != 0) {
        if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
          vdbeReleaseAndSetInt64();
          return;
        }
        goto LAB_00425b2a;
      }
      *param_1 = (long)iVar2;
      *(undefined2 *)(param_1 + 1) = 4;
    }
  }
LAB_00425abd:
  if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
LAB_00425b2a:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

