
/* __gnu_cxx::char_traits<char>::length(char const*) */

long __gnu_cxx::char_traits<char>::length(char *param_1)

{
  char cVar1;
  long in_FS_OFFSET;
  char local_19;
  long local_18;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  local_18 = 0;
  while( true ) {
    local_19 = '\0';
    cVar1 = eq(param_1 + local_18,&local_19);
    if (cVar1 == '\x01') break;
    local_18 = local_18 + 1;
  }
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return local_18;
}

