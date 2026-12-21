
int catalog_find(char *param_1)

{
  int iVar1;
  int local_c;
  
  local_c = 0;
  while( true ) {
    if (2 < local_c) {
      return -1;
    }
    iVar1 = strcmp(&catalog + (long)local_c * 0x18,param_1);
    if (iVar1 == 0) break;
    local_c = local_c + 1;
  }
  return local_c;
}

