
void sqlite3ColumnSetColl(undefined8 param_1,long *param_2,char *param_3)

{
  char *__s;
  int iVar1;
  size_t sVar2;
  long lVar3;
  long lVar4;
  
  __s = (char *)*param_2;
  if (__s == (char *)0x0) {
    lVar4 = 1;
    iVar1 = 1;
  }
  else {
    sVar2 = strlen(__s);
    iVar1 = ((uint)sVar2 & 0x3fffffff) + 1;
    lVar4 = (long)iVar1;
  }
  if ((*(byte *)((long)param_2 + 0xe) & 4) != 0) {
    sVar2 = strlen(__s + iVar1);
    lVar4 = lVar4 + 1 + (ulong)((uint)sVar2 & 0x3fffffff);
  }
  if (param_3 == (char *)0x0) {
    lVar3 = 1;
    iVar1 = 1;
  }
  else {
    sVar2 = strlen(param_3);
    iVar1 = ((uint)sVar2 & 0x3fffffff) + 1;
    lVar3 = (long)iVar1;
  }
  lVar3 = sqlite3DbRealloc(param_1,__s,lVar3 + lVar4);
  if (lVar3 != 0) {
    *param_2 = lVar3;
    memcpy((void *)(lVar3 + lVar4),param_3,(long)iVar1);
    *(ushort *)((long)param_2 + 0xe) = *(ushort *)((long)param_2 + 0xe) | 0x200;
  }
  return;
}

