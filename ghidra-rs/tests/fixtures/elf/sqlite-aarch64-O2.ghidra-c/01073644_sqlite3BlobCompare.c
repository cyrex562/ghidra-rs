
int sqlite3BlobCompare(int *param_1,int *param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  ushort uVar4;
  c_int cVar5;
  int iVar6;
  ulong uVar7;
  char *pcVar8;
  ulong uVar9;
  
  uVar4 = *(ushort *)(param_1 + 2);
  uVar2 = param_1[3];
  uVar7 = (ulong)uVar2;
  uVar3 = param_2[3];
  uVar9 = (ulong)uVar3;
  if (((*(ushort *)(param_2 + 2) | uVar4) >> 0xe & 1) == 0) {
    uVar1 = uVar2;
    if ((int)uVar3 <= (int)uVar2) {
      uVar1 = uVar3;
    }
    cVar5 = memcmp(*(u8 **)(param_1 + 4),*(u8 **)(param_2 + 4),(long)(int)uVar1);
    iVar6 = uVar2 - uVar3;
    if (cVar5 != 0) {
      iVar6 = cVar5;
    }
  }
  else if ((uVar4 & 0x4000 & *(ushort *)(param_2 + 2)) == 0) {
    if ((uVar4 & 0x4000) == 0) {
      if (0 < (int)uVar2) {
        pcVar8 = *(char **)(param_1 + 4);
        do {
          if (*pcVar8 != '\0') {
            return 1;
          }
          uVar7 = uVar7 - 1;
          pcVar8 = pcVar8 + 1;
        } while (uVar7 != 0);
      }
      iVar6 = uVar2 - *param_2;
    }
    else {
      if (0 < (int)uVar3) {
        pcVar8 = *(char **)(param_2 + 4);
        do {
          if (*pcVar8 != '\0') {
            return -1;
          }
          uVar9 = uVar9 - 1;
          pcVar8 = pcVar8 + 1;
        } while (uVar9 != 0);
      }
      iVar6 = *param_1 - uVar3;
    }
  }
  else {
    iVar6 = *param_1 - *param_2;
  }
  return iVar6;
}

