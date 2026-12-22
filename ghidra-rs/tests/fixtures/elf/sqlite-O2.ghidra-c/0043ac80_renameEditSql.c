
undefined4 renameEditSql(long *param_1,long *param_2,char *param_3,char *param_4,int param_5)

{
  undefined8 uVar1;
  int iVar2;
  undefined4 uVar3;
  size_t sVar4;
  size_t sVar5;
  void *__dest;
  long lVar6;
  long lVar7;
  int iVar8;
  long lVar9;
  byte *__src;
  uint uVar10;
  long *plVar11;
  uint uVar12;
  ulong uVar13;
  uint uVar14;
  long lVar15;
  char *pcVar16;
  uint local_88;
  char *local_80;
  ulong local_78;
  void *local_58;
  char *local_50;
  uint local_40;
  
  sVar4 = strlen(param_3);
  uVar13 = (ulong)((uint)sVar4 & 0x3fffffff);
  uVar12 = (uint)sVar4 & 0x3fffffff;
  uVar1 = *(undefined8 *)(*param_1 + 0x28);
  if (param_4 == (char *)0x0) {
    lVar9 = uVar13 * 2 + 1;
    __dest = (void *)sqlite3DbMallocZero(uVar1,lVar9 * 3);
    if (__dest == (void *)0x0) {
      local_80 = (char *)0x0;
      uVar3 = 7;
      goto LAB_0043ad37;
    }
    local_58 = (void *)((long)__dest + lVar9);
    local_80 = (char *)0x0;
    local_50 = (char *)((long)__dest + uVar13 * 4 + 2);
    local_40 = 0;
    local_78 = 0;
  }
  else {
    sVar4 = strlen(param_4);
    local_80 = (char *)sqlite3MPrintf(uVar1,"\"%w\" ",param_4);
    if (local_80 == (char *)0x0) {
      return 7;
    }
    sVar5 = strlen(local_80);
    local_78 = (ulong)(int)(((uint)sVar5 & 0x3fffffff) - 1);
    __dest = (void *)sqlite3DbMallocZero(uVar1,(long)(int)param_2[1] * local_78 + 1 + uVar13);
    uVar3 = 7;
    if (__dest == (void *)0x0) goto LAB_0043ad37;
    local_50 = (char *)0x0;
    local_88 = (uint)sVar4;
    local_58 = (void *)0x0;
    local_40 = local_88 & 0x3fffffff;
  }
  memcpy(__dest,param_3,uVar13);
  lVar9 = *param_2;
  iVar2 = uVar12 * 2;
  if (lVar9 != 0) {
    do {
      lVar7 = *(long *)(lVar9 + 0x18);
      plVar11 = param_2;
      if (lVar7 == 0) {
        lVar7 = 0;
      }
      else {
        lVar15 = lVar9;
        do {
          if (*(ulong *)(lVar15 + 8) < *(ulong *)(lVar7 + 8)) {
            lVar15 = lVar7;
          }
          lVar7 = *(long *)(lVar7 + 0x18);
        } while (lVar7 != 0);
        if (lVar9 == lVar15) {
          lVar7 = *(long *)(lVar15 + 0x18);
          lVar9 = lVar15;
        }
        else {
          lVar9 = *param_2;
          do {
            lVar6 = lVar9;
            lVar9 = *(long *)(lVar6 + 0x18);
          } while (lVar9 != lVar15);
          lVar7 = *(long *)(lVar15 + 0x18);
          plVar11 = (long *)(lVar6 + 0x18);
          lVar9 = lVar15;
        }
      }
      *plVar11 = lVar7;
      __src = *(byte **)(lVar9 + 8);
      uVar10 = *(uint *)(lVar9 + 0x10);
      if (param_4 == (char *)0x0) {
        memcpy(local_58,__src,(ulong)uVar10);
        *(undefined1 *)((long)local_58 + (ulong)*(uint *)(lVar9 + 0x10)) = 0;
        sqlite3Dequote(local_58);
        sqlite3_snprintf(iVar2,local_50,&DAT_004b761d,local_58);
        if (local_50 == (char *)0x0) {
          uVar13 = 0;
          uVar14 = 0;
        }
        else {
          sVar4 = strlen(local_50);
          uVar13 = (ulong)((uint)sVar4 & 0x3fffffff);
          uVar14 = (uint)sVar4 & 0x3fffffff;
        }
        __src = *(byte **)(lVar9 + 8);
        uVar10 = *(uint *)(lVar9 + 0x10);
        pcVar16 = local_50;
      }
      else if ((param_5 == 0) && ((sqlite3CtypeMap[*__src] & 0x46) != 0)) {
        uVar13 = (ulong)(int)local_40;
        pcVar16 = param_4;
        uVar14 = local_40;
      }
      else {
        pcVar16 = local_80;
        if (__src[uVar10] == 0x22) {
          uVar14 = (uint)local_78 + 1;
          uVar13 = (ulong)uVar14;
        }
        else {
          uVar13 = local_78 & 0xffffffff;
          uVar14 = (uint)local_78;
        }
      }
      iVar8 = (int)__src - (int)param_3;
      if (uVar14 != uVar10) {
        memmove((void *)((ulong)(uVar14 + iVar8) + (long)__dest),
                (void *)((long)__dest + (ulong)(uVar10 + iVar8)),(ulong)(uVar12 - (uVar10 + iVar8)))
        ;
        uVar12 = (uVar12 - *(int *)(lVar9 + 0x10)) + uVar14;
        *(undefined1 *)((long)__dest + (long)(int)uVar12) = 0;
      }
      memcpy((void *)((long)iVar8 + (long)__dest),pcVar16,uVar13);
      sqlite3DbFreeNN(uVar1,lVar9);
      lVar9 = *param_2;
    } while (lVar9 != 0);
  }
  setResultStrOrError(param_1,__dest,0xffffffff,1,0xffffffffffffffff);
  sqlite3DbFreeNN(uVar1,__dest);
  uVar3 = 0;
LAB_0043ad37:
  sqlite3_free(local_80);
  return uVar3;
}

