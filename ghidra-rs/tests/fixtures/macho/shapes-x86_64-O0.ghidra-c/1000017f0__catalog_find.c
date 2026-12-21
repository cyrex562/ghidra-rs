
int _catalog_find(char *param_1)

{
  int iVar1;
  int local_1c;
  
  local_1c = 0;
  while( true ) {
    if (2 < local_1c) {
      return -1;
    }
    iVar1 = _strcmp(&_catalog + (long)local_1c * 0x18,param_1);
    if (iVar1 == 0) break;
    local_1c = local_1c + 1;
  }
  return local_1c;
}

