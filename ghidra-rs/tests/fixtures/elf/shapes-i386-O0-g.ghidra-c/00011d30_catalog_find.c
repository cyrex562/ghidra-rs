
/* WARNING: Unknown calling convention */

int catalog_find(char *name)

{
  int iVar1;
  int i;
  
  i = 0;
  while( true ) {
    if (2 < i) {
      return -1;
    }
    iVar1 = strcmp(catalog[i].name,name);
    if (iVar1 == 0) break;
    i = i + 1;
  }
  return i;
}

