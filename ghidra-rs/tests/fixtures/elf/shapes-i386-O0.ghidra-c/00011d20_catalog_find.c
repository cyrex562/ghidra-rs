
int catalog_find(char *param_1)

{
  int iVar1;
  int local_10;
  
  local_10 = 0;
  while( true ) {
    if (2 < local_10) {
      return -1;
    }
    iVar1 = strcmp(&catalog + local_10 * 0x18,param_1);
    if (iVar1 == 0) break;
    local_10 = local_10 + 1;
  }
  return local_10;
}

