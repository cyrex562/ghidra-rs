
size_t __gnu_cxx::char_traits<char>::length(char_type *__p)

{
  bool bVar1;
  long in_FS_OFFSET;
  char_type *__p_local;
  char_type local_19;
  size_t __i;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  __i = 0;
  while( true ) {
    local_19 = '\0';
    bVar1 = eq(__p + __i,&local_19);
    if (bVar1) break;
    __i = __i + 1;
  }
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return __i;
}

