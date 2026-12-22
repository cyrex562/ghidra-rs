
int sqlite3BlobCompare(int *param_1,int *param_2)

{
  ushort uVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  char *pcVar5;
  char *pcVar6;
  
  uVar1 = *(ushort *)(param_1 + 2);
  iVar2 = param_1[3];
  iVar3 = param_2[3];
  if (((uVar1 | *(ushort *)(param_2 + 2)) & 0x4000) == 0) {
    iVar4 = iVar3;
    if (iVar2 <= iVar3) {
      iVar4 = iVar2;
    }
    iVar4 = memcmp(*(void **)(param_1 + 4),*(void **)(param_2 + 4),(long)iVar4);
    if (iVar4 == 0) {
      iVar4 = iVar2 - iVar3;
    }
    return iVar4;
  }
  if ((*(ushort *)(param_2 + 2) & uVar1 & 0x4000) != 0) {
    return *param_1 - *param_2;
  }
  if ((uVar1 & 0x4000) == 0) {
    if (0 < iVar2) {
      pcVar5 = *(char **)(param_1 + 4);
      pcVar6 = pcVar5 + iVar2;
      do {
        if (*pcVar5 != '\0') {
          return 1;
        }
        pcVar5 = pcVar5 + 1;
      } while (pcVar5 != pcVar6);
    }
    return iVar2 - *param_2;
  }
  if (0 < iVar3) {
    pcVar5 = *(char **)(param_2 + 4);
    pcVar6 = pcVar5 + iVar3;
    do {
      if (*pcVar5 != '\0') {
        return -1;
      }
      pcVar5 = pcVar5 + 1;
    } while (pcVar6 != pcVar5);
  }
  return *param_1 - iVar3;
}

