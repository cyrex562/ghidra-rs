
int catalog_find(char *param_1)

{
  int iVar1;
  int local_14;
  
  local_14 = 0;
  while( true ) {
    if (2 < local_14) {
      return -1;
    }
    iVar1 = strcmp(&catalog + local_14 * 0x18,param_1);
    if (iVar1 == 0) break;
    local_14 = local_14 + 1;
  }
  return local_14;
}

