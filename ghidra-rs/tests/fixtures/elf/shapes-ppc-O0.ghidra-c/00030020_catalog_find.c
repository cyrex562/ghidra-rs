
int catalog_find(c_char *param_1)

{
  c_int cVar1;
  int local_10;
  
  local_10 = 0;
  while( true ) {
    if (2 < local_10) {
      return -1;
    }
    cVar1 = strcmp(&catalog + local_10 * 0x18,param_1);
    if (cVar1 == 0) break;
    local_10 = local_10 + 1;
  }
  return local_10;
}

