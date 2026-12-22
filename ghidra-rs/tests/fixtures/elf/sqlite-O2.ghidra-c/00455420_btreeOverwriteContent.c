
int btreeOverwriteContent(long param_1,char *param_2,long param_3,int param_4,int param_5)

{
  int iVar1;
  int iVar2;
  char *pcVar3;
  size_t __n;
  
  iVar1 = *(int *)(param_3 + 0x24) - param_4;
  if (iVar1 < 1) {
    if (0 < param_5) {
      iVar1 = 0;
      pcVar3 = param_2;
      do {
        if (*pcVar3 != '\0') {
          if (param_5 <= iVar1) {
            return 0;
          }
          iVar2 = sqlite3PagerWrite(*(undefined8 *)(param_1 + 0x70));
          if (iVar2 == 0) {
            memset(param_2 + iVar1,0,(long)(param_5 - iVar1));
            return 0;
          }
          return iVar2;
        }
        iVar1 = iVar1 + 1;
        pcVar3 = pcVar3 + 1;
      } while (param_5 != iVar1);
    }
  }
  else {
    __n = (size_t)param_5;
    if (iVar1 < param_5) {
      __n = (size_t)iVar1;
      iVar1 = btreeOverwriteContent
                        (param_1,param_2 + __n,param_3,*(int *)(param_3 + 0x24),param_5 - iVar1);
      if (iVar1 != 0) {
        return iVar1;
      }
    }
    iVar1 = memcmp(param_2,(void *)((long)param_4 + *(long *)(param_3 + 0x10)),__n);
    if (iVar1 != 0) {
      iVar1 = sqlite3PagerWrite(*(undefined8 *)(param_1 + 0x70));
      if (iVar1 == 0) {
        memmove(param_2,(void *)(*(long *)(param_3 + 0x10) + (long)param_4),__n);
        return 0;
      }
      return iVar1;
    }
  }
  return 0;
}

