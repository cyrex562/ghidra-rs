
/* WARNING: Removing unreachable block (ram,0x01060030) */
/* WARNING: Removing unreachable block (ram,0x0106007c) */

int vdbeCommit(long *param_1,undefined8 param_2)

{
  char cVar1;
  bool bVar2;
  long *plVar3;
  int iVar4;
  int iVar5;
  uint uVar6;
  c_char *pcVar7;
  usize uVar8;
  long lVar9;
  long *plVar10;
  long lVar11;
  long lVar12;
  ulong uVar13;
  long lVar14;
  long lVar15;
  uint local_68;
  int local_64;
  long *local_48;
  
  lVar11 = param_1[0x47];
  lVar12 = 0;
  param_1[0x47] = 0;
  while (lVar12 < *(int *)((long)param_1 + 0x214)) {
    plVar10 = *(long **)(*(long *)(lVar11 + lVar12 * 8) + 0x10);
    if ((plVar10 == (long *)0x0) || (*(code **)(*plVar10 + 0x78) == (code *)0x0)) {
      lVar12 = lVar12 + 1;
    }
    else {
      iVar4 = (**(code **)(*plVar10 + 0x78))(plVar10);
      sqlite3VtabImportErrmsg(param_2,plVar10);
      lVar12 = lVar12 + 1;
      if (iVar4 != 0) {
        param_1[0x47] = lVar11;
        return iVar4;
      }
    }
  }
  lVar12 = 0;
  iVar4 = 0;
  bVar2 = false;
  param_1[0x47] = lVar11;
  while (lVar12 < (int)param_1[5]) {
    lVar11 = param_1[4] + lVar12 * 0x20;
    plVar10 = *(long **)(lVar11 + 8);
    if ((plVar10 == (long *)0x0) || ((char)plVar10[2] != '\x02')) {
      iVar5 = 0;
    }
    else {
      cVar1 = *(char *)(lVar11 + 0x10);
      lVar11 = *(long *)plVar10[1];
      ((long *)plVar10[1])[1] = *plVar10;
      if ((((cVar1 != '\x01') && ((1L << ((ulong)*(byte *)(lVar11 + 9) & 0x3f) & 0x34U) == 0)) &&
          (*(char *)(lVar11 + 0x10) == '\0')) && (*(char *)(lVar11 + 0x14) == '\0')) {
        iVar4 = iVar4 + 1;
      }
      if (*(int *)(lVar11 + 0x30) != 0) {
        return *(int *)(lVar11 + 0x30);
      }
      if (*(long *)(lVar11 + 0x120) == 0) {
        while( true ) {
          if ((3 < *(byte *)(lVar11 + 0x16)) && (*(byte *)(lVar11 + 0x16) != 5)) goto LAB_0105fee0;
          if (*(char *)(lVar11 + 0x11) != '\0') goto LAB_0105ff38;
          iVar5 = (**(code **)(**(long **)(lVar11 + 0x48) + 0x38))(*(long **)(lVar11 + 0x48),4);
          if (iVar5 != 5) break;
          iVar5 = (**(code **)(lVar11 + 0xe0))(*(undefined8 *)(lVar11 + 0xe8));
          if (iVar5 == 0) {
            return 5;
          }
        }
        if (iVar5 == 0) {
LAB_0105ff38:
          iVar5 = 0;
          *(undefined1 *)(lVar11 + 0x16) = 4;
        }
        bVar2 = true;
      }
      else {
LAB_0105fee0:
        iVar5 = 0;
        bVar2 = true;
      }
    }
    lVar12 = lVar12 + 1;
    if (iVar5 != 0) {
      return iVar5;
    }
  }
  if (((bVar2) && ((code *)param_1[0x23] != (code *)0x0)) &&
     (iVar5 = (*(code *)param_1[0x23])(param_1[0x22]), iVar5 != 0)) {
    return 0x213;
  }
  lVar12 = **(long **)(*(long *)(param_1[4] + 8) + 8);
  cVar1 = *(char *)(lVar12 + 0x13);
  if (cVar1 == '\0') {
    pcVar7 = *(c_char **)(lVar12 + 0xd0);
    if (pcVar7 == (c_char *)0x0) goto LAB_0105ffe8;
  }
  else {
    pcVar7 = (c_char *)((long)&sqlite3PagerFilename_zFake + 4);
  }
  uVar8 = strlen(pcVar7);
  if (((uVar8 & 0x3fffffff) == 0) || (iVar4 < 2)) {
LAB_0105ffe8:
    lVar12 = -1;
    lVar11 = 8;
    while (lVar12 = lVar12 + 1, lVar12 < (int)param_1[5]) {
      if (*(long *)(param_1[4] + lVar11) == 0) {
        lVar11 = lVar11 + 0x20;
      }
      else {
        iVar4 = sqlite3BtreeCommitPhaseOne(*(long *)(param_1[4] + lVar11),0);
        lVar11 = lVar11 + 0x20;
        if (iVar4 != 0) {
          return iVar4;
        }
      }
    }
    lVar12 = -1;
    lVar11 = 8;
    while (lVar12 = lVar12 + 1, lVar12 < (int)param_1[5]) {
      if (*(long *)(param_1[4] + lVar11) == 0) {
        lVar11 = lVar11 + 0x20;
      }
      else {
        iVar4 = sqlite3BtreeCommitPhaseTwo(*(long *)(param_1[4] + lVar11),0);
        lVar11 = lVar11 + 0x20;
        if (iVar4 != 0) {
          return iVar4;
        }
      }
    }
LAB_010605dc:
    callFinaliser(param_1,0x80);
    return 0;
  }
  lVar11 = *param_1;
  if (cVar1 == '\0') {
    pcVar7 = *(c_char **)(lVar12 + 0xd0);
    local_48 = (long *)0x0;
    if (pcVar7 == (c_char *)0x0) {
      uVar13 = 0;
      goto LAB_01060098;
    }
  }
  else {
    pcVar7 = (c_char *)((long)&sqlite3PagerFilename_zFake + 4);
  }
  local_48 = (long *)0x0;
  uVar8 = strlen(pcVar7);
  uVar13 = uVar8 & 0x3fffffff;
LAB_01060098:
  plVar10 = (long *)sqlite3MPrintf(param_1,"%.4c%s%.16c",0,pcVar7,0);
  if (plVar10 == (long *)0x0) {
    return 7;
  }
  sqlite3_randomness(4,&local_68);
  sqlite3_snprintf(0xd,(long)plVar10 + uVar13 + 4,"-mj%06X9%02X",local_68 >> 8,local_68 & 0xff);
  iVar4 = (**(code **)(lVar11 + 0x38))(lVar11,(long)plVar10 + 4,0,&local_64);
  if ((iVar4 == 0) && (local_64 != 0)) {
    sqlite3_log(0xd,"MJ collide: %s",(long)plVar10 + 4);
    sqlite3_randomness(4,&local_68);
    sqlite3_snprintf(0xd,(long)plVar10 + uVar13 + 4,"-mj%06X9%02X",local_68 >> 8,local_68 & 0xff);
    iVar4 = (**(code **)(lVar11 + 0x38))(lVar11,(long)plVar10 + 4,0,&local_64);
    if ((iVar4 == 0) && (local_64 != 0)) {
      uVar6 = 1;
      do {
        uVar6 = uVar6 + 1;
        if (100 < uVar6) {
          sqlite3_log(0xd,"MJ delete: %s",(long)plVar10 + 4);
          if (*(code **)(lVar11 + 0x30) != (code *)0x0) {
            (**(code **)(lVar11 + 0x30))(lVar11,(long)plVar10 + 4,0);
          }
          goto LAB_010601e8;
        }
        sqlite3_randomness(4,&local_68);
        sqlite3_snprintf(0xd,(long)plVar10 + uVar13 + 4,"-mj%06X9%02X",local_68 >> 8,local_68 & 0xff
                        );
        iVar4 = (**(code **)(lVar11 + 0x38))(lVar11,(long)plVar10 + 4,0,&local_64);
      } while ((iVar4 == 0) && (local_64 != 0));
    }
  }
  if (iVar4 == 0) {
LAB_010601e8:
    iVar4 = sqlite3OsOpenMalloc(lVar11,(long)plVar10 + 4,&local_48,0x4016,0);
    plVar3 = local_48;
    if (iVar4 == 0) {
      iVar4 = (int)param_1[5];
      if (0 < iVar4) {
        lVar14 = 0;
        lVar12 = 0;
        lVar15 = 8;
        do {
          lVar9 = *(long *)(param_1[4] + lVar15);
          if (((lVar9 != 0) && (*(char *)(lVar9 + 0x10) == '\x02')) &&
             (pcVar7 = *(c_char **)(**(long **)(lVar9 + 8) + 0xd8), pcVar7 != (c_char *)0x0)) {
            uVar8 = strlen(pcVar7);
            iVar4 = (**(code **)(*plVar3 + 0x18))
                              (plVar3,pcVar7,((uint)uVar8 & 0x3fffffff) + 1,lVar12);
            if (iVar4 != 0) {
              if (*plVar3 != 0) {
                (**(code **)(*plVar3 + 8))(plVar3);
                *plVar3 = 0;
              }
              if (sqlite3Config != 0) {
                iVar5 = (*DAT_01118580)(plVar3);
                sqlite3Stat = sqlite3Stat - iVar5;
                DAT_0111a540 = DAT_0111a540 + -1;
              }
              (*DAT_01118570)(plVar3);
              if (*(code **)(lVar11 + 0x30) != (code *)0x0) {
                (**(code **)(lVar11 + 0x30))(lVar11,(long)plVar10 + 4,0);
              }
              if (param_1[0x5f] != 0) goto LAB_01060214;
              if (plVar10 < (long *)param_1[0x3d]) {
                if ((long *)param_1[0x3b] <= plVar10) goto LAB_0106054c;
                if ((long *)param_1[0x3c] <= plVar10) goto LAB_0106055c;
              }
              if (sqlite3Config != 0) {
                iVar5 = (*DAT_01118580)(plVar10);
                sqlite3Stat = sqlite3Stat - iVar5;
                DAT_0111a540 = DAT_0111a540 + -1;
              }
              goto LAB_0106029c;
            }
            uVar8 = strlen(pcVar7);
            iVar4 = (int)param_1[5];
            lVar12 = lVar12 + (uVar8 & 0x3fffffff) + 1;
          }
          lVar14 = lVar14 + 1;
          lVar15 = lVar15 + 0x20;
        } while (lVar14 < iVar4);
      }
      uVar6 = (**(code **)(*plVar3 + 0x60))(plVar3);
      if (((uVar6 >> 10 & 1) == 0) && (iVar4 = (**(code **)(*plVar3 + 0x28))(plVar3,2), iVar4 != 0))
      {
        sqlite3OsCloseFree(plVar3);
        if (*(code **)(lVar11 + 0x30) != (code *)0x0) {
          (**(code **)(lVar11 + 0x30))(lVar11,(long)plVar10 + 4,0);
        }
      }
      else {
        lVar12 = -1;
        lVar14 = 8;
        do {
          while( true ) {
            lVar12 = lVar12 + 1;
            if ((int)param_1[5] <= lVar12) {
              sqlite3OsCloseFree(plVar3);
              if (*(code **)(lVar11 + 0x30) == (code *)0x0) {
                sqlite3DbFree(param_1,plVar10);
              }
              else {
                iVar4 = (**(code **)(lVar11 + 0x30))(lVar11,(long)plVar10 + 4,1);
                sqlite3DbFree(param_1,plVar10);
                if (iVar4 != 0) {
                  return iVar4;
                }
              }
              if (sqlite3Hooks_0 != (code *)0x0) {
                (*sqlite3Hooks_0)();
              }
              iVar4 = (int)param_1[5];
              if (0 < iVar4) {
                lVar12 = 0;
                lVar11 = 8;
                do {
                  if (*(long *)(param_1[4] + lVar11) != 0) {
                    sqlite3BtreeCommitPhaseTwo(*(long *)(param_1[4] + lVar11),1);
                    iVar4 = (int)param_1[5];
                  }
                  lVar12 = lVar12 + 1;
                  lVar11 = lVar11 + 0x20;
                } while (lVar12 < iVar4);
              }
              if (sqlite3Hooks_1 != (code *)0x0) {
                (*sqlite3Hooks_1)();
              }
              goto LAB_010605dc;
            }
            if (*(long *)(param_1[4] + lVar14) != 0) break;
            lVar14 = lVar14 + 0x20;
          }
          iVar4 = sqlite3BtreeCommitPhaseOne(*(long *)(param_1[4] + lVar14),(long)plVar10 + 4);
          lVar14 = lVar14 + 0x20;
        } while (iVar4 == 0);
        sqlite3OsCloseFree(plVar3);
      }
      sqlite3DbFree(param_1,plVar10);
      return iVar4;
    }
  }
  if (param_1 != (long *)0x0) {
    if (param_1[0x5f] != 0) {
LAB_01060214:
      measureAllocationSize(param_1,plVar10);
      return iVar4;
    }
    if (plVar10 < (long *)param_1[0x3d]) {
      if ((long *)param_1[0x3b] <= plVar10) {
LAB_0106054c:
        lVar12 = param_1[0x3a];
        param_1[0x3a] = (long)plVar10;
        *plVar10 = lVar12;
        return iVar4;
      }
      if ((long *)param_1[0x3c] <= plVar10) {
LAB_0106055c:
        lVar12 = param_1[0x38];
        param_1[0x38] = (long)plVar10;
        *plVar10 = lVar12;
        return iVar4;
      }
    }
  }
  if (sqlite3Config != 0) {
    iVar5 = (*DAT_01118580)(plVar10);
    sqlite3Stat = sqlite3Stat - iVar5;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
LAB_0106029c:
  (*DAT_01118570)(plVar10);
  return iVar4;
}

