
int getToken(long *param_1)

{
  int iVar1;
  long lVar2;
  long in_FS_OFFSET;
  int local_24;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  lVar2 = *param_1;
  do {
    iVar1 = sqlite3GetToken(lVar2,&local_24);
    lVar2 = lVar2 + iVar1;
  } while (local_24 == 0xb6);
  if ((local_24 - 0x74U < 2 || local_24 - 0xa3U < 2) || (local_24 == 0x3b)) {
    local_24 = 0x3b;
  }
  else if (*(short *)(yyFallback + (long)local_24 * 2) == 0x3b) {
    local_24 = 0x3b;
  }
  *param_1 = lVar2;
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return local_24;
}

