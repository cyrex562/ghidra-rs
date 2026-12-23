
int str_hash(char *s)

{
  uint local_c;
  byte *local_8;
  
                    /* Unresolved local var: uint h@[???] */
  local_c = 0x1505;
  for (local_8 = (byte *)s; *local_8 != 0; local_8 = local_8 + 1) {
    local_c = local_c * 0x21 + (uint)*local_8;
  }
  return local_c & 0x7fffffff;
}

