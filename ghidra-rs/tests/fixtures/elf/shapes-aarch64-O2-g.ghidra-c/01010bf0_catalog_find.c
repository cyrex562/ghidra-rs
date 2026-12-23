
int catalog_find(char *name)

{
  int iVar1;
  int iVar2;
  
                    /* Unresolved local var: int i@[???] */
  iVar1 = strcmp(catalog[0].name,name);
  iVar2 = 0;
  if (iVar1 != 0) {
    iVar2 = strcmp(catalog[1].name,name);
    if (iVar2 == 0) {
      iVar2 = 1;
    }
    else {
      iVar1 = strcmp(catalog[2].name,name);
      iVar2 = 2;
      if (iVar1 != 0) {
        iVar2 = -1;
      }
    }
  }
  return iVar2;
}

