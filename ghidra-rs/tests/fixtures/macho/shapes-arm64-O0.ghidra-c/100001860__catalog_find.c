
int _catalog_find(char *param_1)

{
  int iVar1;
  int local_24;
  
  local_24 = 0;
  while( true ) {
    if (2 < local_24) {
      return -1;
    }
    iVar1 = _strcmp(&_catalog + (long)local_24 * 0x18,param_1);
    if (iVar1 == 0) break;
    local_24 = local_24 + 1;
  }
  return local_24;
}

