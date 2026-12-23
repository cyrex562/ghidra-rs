
undefined4 sqlite3_bind_parameter_index(long param_1,c_char *param_2)

{
  undefined4 *puVar1;
  int iVar2;
  int iVar3;
  usize uVar4;
  long lVar5;
  int iVar6;
  
  if (param_2 == (c_char *)0x0) {
    return 0;
  }
  uVar4 = strlen(param_2);
  if ((param_1 != 0) && (lVar5 = *(long *)(param_1 + 0xb8), lVar5 != 0)) {
    iVar2 = *(int *)(lVar5 + 4);
    iVar6 = 2;
    do {
      puVar1 = (undefined4 *)(lVar5 + (long)iVar6 * 4);
      iVar3 = strncmp((char *)(puVar1 + 2),(char *)param_2,uVar4 & 0x3fffffff);
      if ((iVar3 == 0) && (*(char *)((long)(puVar1 + 2) + (uVar4 & 0x3fffffff)) == '\0')) {
        return *puVar1;
      }
      iVar6 = puVar1[1] + iVar6;
    } while (iVar6 < iVar2);
  }
  return 0;
}

