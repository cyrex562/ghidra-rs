
ulong sqlite3TableAffinity(ulong *param_1,long param_2,ulong param_3)

{
  uint uVar1;
  size_t sVar2;
  undefined1 *puVar3;
  ulong uVar4;
  char *__s;
  long lVar5;
  char *pcVar6;
  int iVar7;
  long lVar8;
  long lVar9;
  
  if ((*(byte *)(param_2 + 0x32) & 1) == 0) {
    __s = *(char **)(param_2 + 0x18);
    if (__s == (char *)0x0) {
      uVar4 = *param_1;
      __s = (char *)sqlite3Malloc((long)(*(short *)(param_2 + 0x36) + 1));
      if (__s == (char *)0x0) {
        uVar4 = sqlite3OomFault(uVar4);
        return uVar4;
      }
      lVar8 = 0;
      iVar7 = 0;
      if (0 < *(short *)(param_2 + 0x36)) {
        do {
          lVar5 = lVar8 * 0x10 + *(long *)(param_2 + 8);
          if ((*(byte *)(lVar5 + 0xe) & 0x20) == 0) {
            lVar9 = (long)iVar7;
            iVar7 = iVar7 + 1;
            __s[lVar9] = *(char *)(lVar5 + 9);
          }
          lVar8 = lVar8 + 1;
        } while ((int)lVar8 < (int)*(short *)(param_2 + 0x36));
      }
      pcVar6 = __s + iVar7;
      do {
        *pcVar6 = '\0';
        if (__s == pcVar6) break;
        pcVar6 = pcVar6 + -1;
      } while (*pcVar6 < 'B');
      *(char **)(param_2 + 0x18) = __s;
    }
    sVar2 = strlen(__s);
    uVar1 = (uint)sVar2 & 0x3fffffff;
    uVar4 = (ulong)uVar1;
    if ((sVar2 & 0x3fffffff) != 0) {
      if ((int)param_3 == 0) {
        uVar4 = sqlite3VdbeChangeP4(param_1,0xffffffff,__s,uVar1);
        return uVar4;
      }
      sqlite3VdbeAddOp4(param_1,0x5e,param_3 & 0xffffffff,uVar1,0,__s);
    }
  }
  else {
    if ((int)param_3 == 0) {
      puVar3 = &dummy_68;
      if (*(char *)(*param_1 + 99) == '\0') {
        puVar3 = (undefined1 *)(param_1[0x12] + ((long)(int)param_1[0x13] * 3 + -3) * 8);
        puVar3[1] = 0xfa;
        *(long *)(puVar3 + 0x10) = param_2;
      }
      *puVar3 = 0x5d;
      uVar4 = sqlite3VdbeAddOp3(param_1,0x5f,*(undefined4 *)(puVar3 + 4),*(undefined4 *)(puVar3 + 8)
                                ,*(undefined4 *)(puVar3 + 0xc));
      return uVar4;
    }
    sqlite3VdbeAddOp3(param_1,0x5d,param_3,(int)*(short *)(param_2 + 0x38),0);
    uVar4 = *param_1;
    if (*(char *)(uVar4 + 99) == '\0') {
      lVar8 = (long)(int)param_1[0x13] * 3 + -3;
      uVar4 = param_1[0x12];
      *(undefined1 *)(uVar4 + 1 + lVar8 * 8) = 0xfa;
      *(long *)(uVar4 + 0x10 + lVar8 * 8) = param_2;
      return uVar4;
    }
  }
  return uVar4;
}

