
/* WARNING: Unknown calling convention */

int catalog_find(char *name)

{
  int iVar1;
  
                    /* Unresolved local var: int i@[???] */
  iVar1 = strcmp(catalog[0].name,name);
  if (iVar1 == 0) {
    iVar1 = 0;
  }
  else {
    iVar1 = strcmp(catalog[1].name,name);
    if (iVar1 == 0) {
      iVar1 = 1;
    }
    else {
      iVar1 = strcmp(catalog[2].name,name);
      iVar1 = (uint)(iVar1 == 0) * 3 + -1;
    }
  }
  return iVar1;
}

