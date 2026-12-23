
int catalog_find(char *name)

{
  int iVar1;
  int iVar2;
  item *__s1;
  
                    /* Unresolved local var: int i@[???] */
  __s1 = catalog;
  iVar2 = 0;
  do {
    iVar1 = strcmp(__s1->name,name);
    if (iVar1 == 0) {
      return iVar2;
    }
    iVar2 = iVar2 + 1;
    __s1 = __s1 + 1;
  } while (iVar2 != 3);
  return -1;
}

