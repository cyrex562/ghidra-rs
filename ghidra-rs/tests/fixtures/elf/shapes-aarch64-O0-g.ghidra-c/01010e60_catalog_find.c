
int catalog_find(char *name)

{
  int iVar1;
  int local_24;
  
                    /* Unresolved local var: int i@[DW_OP_breg31(sp): +12] */
  local_24 = 0;
  while( true ) {
    if (2 < local_24) {
      return -1;
    }
    iVar1 = strcmp(catalog[local_24].name,name);
    if (iVar1 == 0) break;
    local_24 = local_24 + 1;
  }
  return local_24;
}

