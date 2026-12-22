
undefined4
sqlite3ParseUri_constprop_0
          (char *param_1,int *param_2,uint *param_3,long *param_4,undefined8 *param_5,
          undefined8 *param_6)

{
  long *plVar1;
  byte bVar2;
  uint uVar3;
  char cVar4;
  int iVar5;
  int iVar6;
  uint uVar7;
  size_t sVar8;
  undefined4 *puVar9;
  undefined8 uVar10;
  int *piVar11;
  uint uVar12;
  undefined4 uVar13;
  int iVar14;
  long lVar15;
  long lVar16;
  char *pcVar17;
  int iVar18;
  uint uVar19;
  char *__s;
  undefined **ppuVar20;
  char *pcVar21;
  uint uVar22;
  bool bVar23;
  char *local_48;
  char *local_40;
  
  uVar12 = *param_3;
  if (param_2 == (int *)0x0) {
    iVar6 = 8;
    uVar22 = 0;
LAB_0045c4d9:
    iVar5 = sqlite3_initialize();
    if ((iVar5 != 0) || (puVar9 = (undefined4 *)sqlite3Malloc(iVar6), puVar9 == (undefined4 *)0x0))
    {
      return 7;
    }
    *puVar9 = 0;
    __s = (char *)(puVar9 + 1);
    if (uVar22 != 0) {
      memcpy(__s,param_2,(long)(int)uVar22);
    }
    pcVar17 = __s + (int)uVar22;
    pcVar17[0] = '\0';
    pcVar17[1] = '\0';
    pcVar17[2] = '\0';
    pcVar17[3] = '\0';
    uVar12 = uVar12 & 0xffffffbf;
    goto LAB_0045c51c;
  }
  sVar8 = strlen((char *)param_2);
  uVar22 = (uint)sVar8 & 0x3fffffff;
  iVar6 = uVar22 + 8;
  if ((uVar12 & 0x40) == 0) {
    if ((DAT_004d9166 != '\0') && (4 < uVar22)) goto LAB_0045c4cd;
    goto LAB_0045c4d9;
  }
  if (uVar22 < 5) goto LAB_0045c4d9;
LAB_0045c4cd:
  if ((*param_2 != 0x656c6966) || ((char)param_2[1] != ':')) goto LAB_0045c4d9;
  uVar7 = 0;
  if (uVar22 - 1 < 0xf) {
LAB_0045c700:
    do {
      uVar7 = uVar7 + 1;
    } while ((int)uVar7 < (int)uVar22);
  }
  else {
    piVar11 = param_2;
    do {
      piVar11 = piVar11 + 4;
    } while (param_2 + (ulong)(uVar22 >> 4) * 4 != piVar11);
    uVar7 = (uint)sVar8 & 0x3ffffff0;
    if (uVar22 != uVar7) goto LAB_0045c700;
  }
  iVar6 = sqlite3_initialize();
  if (iVar6 != 0) {
    return 7;
  }
  puVar9 = (undefined4 *)sqlite3Malloc();
  if (puVar9 == (undefined4 *)0x0) {
    return 7;
  }
  *puVar9 = 0;
  __s = (char *)(puVar9 + 1);
  cVar4 = *(char *)((long)param_2 + 5);
  uVar12 = uVar12 | 0x40;
  if (cVar4 != '/') {
    bVar23 = cVar4 != '\0';
    iVar6 = 5;
    goto LAB_0045c763;
  }
  iVar6 = 5;
  if (*(char *)((long)param_2 + 6) != '/') goto LAB_0045c774;
  cVar4 = *(char *)((long)param_2 + 7);
  bVar23 = cVar4 != '\0';
  if ((cVar4 == '/') || (!bVar23)) {
    iVar6 = 7;
LAB_0045c763:
    if ((cVar4 != '#') && (bVar23)) {
LAB_0045c774:
      iVar18 = 0;
      lVar16 = 0;
      iVar5 = 0;
      do {
        iVar14 = iVar6 + 1;
        if (cVar4 == '%') {
          bVar2 = *(byte *)((long)param_2 + (long)iVar14);
          if (((sqlite3CtypeMap[bVar2] & 8) == 0) ||
             ((sqlite3CtypeMap[*(byte *)((long)param_2 + (long)iVar14 + 1)] & 8) == 0))
          goto LAB_0045c7ab;
          iVar14 = iVar6 + 3;
          iVar6 = (int)*(char *)((long)param_2 + (long)(iVar6 + 2));
          iVar6 = ((iVar6 >> 6 & 1U) * 9 + iVar6 & 0xf) +
                  (((int)(char)bVar2 >> 6 & 1U) * 9 + (int)(char)bVar2 & 0xf) * 0x10;
          cVar4 = (char)iVar6;
          if (iVar6 != 0) goto LAB_0045c7ab;
          lVar15 = (long)iVar14;
          cVar4 = *(char *)((long)param_2 + lVar15);
          if ((cVar4 == '\0') || (cVar4 == '#')) goto LAB_0045c988;
          while ((iVar14 = (int)lVar15, cVar4 != '?' || (iVar18 != 0))) {
            if (iVar18 == 1) {
              if ((cVar4 == '=') || (cVar4 == '&')) goto LAB_0045c7b7;
            }
            else if ((cVar4 == '&') && (iVar18 == 2)) {
              iVar18 = 2;
              goto LAB_0045c7b7;
            }
            cVar4 = *(char *)((long)param_2 + lVar15 + 1);
            lVar15 = lVar15 + 1;
            if ((cVar4 == '\0') || (cVar4 == '#')) goto LAB_0045c988;
          }
          iVar18 = 0;
        }
        else {
          if (iVar18 == 1) {
            if ((cVar4 == '&') || (cVar4 == '=')) {
              if (*(char *)((long)puVar9 + lVar16 + 3) == '\0') {
                if ((*(char *)((long)param_2 + (long)iVar14) != '#') &&
                   (*(char *)((long)param_2 + (long)iVar14) != '\0')) {
                  pcVar17 = (char *)((long)iVar6 + (long)param_2);
                  while (*pcVar17 != '&') {
                    pcVar21 = pcVar17 + 2;
                    iVar14 = iVar14 + 1;
                    pcVar17 = pcVar17 + 1;
                    if ((*pcVar21 == '\0') || (*pcVar21 == '#')) goto LAB_0045cc5f;
                  }
                  goto LAB_0045c7b7;
                }
LAB_0045cc5f:
                pcVar17 = __s + lVar16;
                goto LAB_0045cc62;
              }
              if (cVar4 == '&') {
                iVar5 = iVar5 + 1;
                __s[lVar16] = '\0';
                cVar4 = '\0';
                lVar16 = (long)iVar5;
              }
              else {
                iVar18 = 2;
                cVar4 = '\0';
              }
            }
          }
          else if (((iVar18 == 0) && (cVar4 == '?')) || ((iVar18 == 2 && (cVar4 == '&')))) {
            iVar18 = 1;
            cVar4 = '\0';
          }
LAB_0045c7ab:
          __s[lVar16] = cVar4;
          iVar5 = iVar5 + 1;
          lVar16 = (long)iVar5;
        }
LAB_0045c7b7:
        cVar4 = *(char *)((long)param_2 + (long)iVar14);
        if ((cVar4 == '\0') || (iVar6 = iVar14, cVar4 == '#')) goto LAB_0045c988;
      } while( true );
    }
    pcVar17 = __s;
    goto LAB_0045c995;
  }
  piVar11 = param_2 + 2;
  iVar6 = 7;
  do {
    iVar18 = iVar6;
    iVar5 = *piVar11;
    piVar11 = (int *)((long)piVar11 + 1);
    iVar6 = iVar18 + 1;
    if ((char)iVar5 == '\0') break;
  } while ((char)iVar5 != '/');
  if (((iVar6 == 0x10) && (*(long *)((long)param_2 + 7) == 0x736f686c61636f6c)) &&
     (*(char *)((long)param_2 + 0xf) == 't')) {
    cVar4 = (char)param_2[4];
    bVar23 = cVar4 != '\0';
    iVar6 = 0x10;
    goto LAB_0045c763;
  }
  uVar10 = sqlite3_mprintf("invalid uri authority: %.*s",iVar18 + -6,(long)param_2 + 7);
  uVar13 = 1;
  goto LAB_0045c8f0;
LAB_0045c988:
  pcVar17 = __s + lVar16;
  if (iVar18 == 1) {
LAB_0045cc62:
    *pcVar17 = '\0';
    pcVar17 = __s + (iVar5 + 1);
  }
LAB_0045c995:
  pcVar17[0] = '\0';
  pcVar17[1] = '\0';
  pcVar17[2] = '\0';
  pcVar17[3] = '\0';
  sVar8 = strlen(__s);
  piVar11 = (int *)((long)puVar9 + (ulong)((uint)sVar8 & 0x3fffffff) + 5);
  if ((char)*piVar11 != '\0') {
    local_48 = param_1;
    do {
      sVar8 = strlen((char *)piVar11);
      uVar22 = (uint)sVar8 & 0x3fffffff;
      pcVar17 = (char *)((long)(int)(uVar22 + 1) + (long)piVar11);
      sVar8 = strlen(pcVar17);
      uVar7 = (uint)sVar8 & 0x3fffffff;
      if (uVar22 == 3) {
        if (((short)*piVar11 == 0x6676) && (*(char *)((long)piVar11 + 2) == 's')) {
          local_48 = pcVar17;
        }
      }
      else if (uVar22 == 5) {
        if ((*piVar11 == 0x68636163) && ((char)piVar11[1] == 'e')) {
          uVar22 = 0x60000;
          uVar19 = 0x60000;
          local_40 = "cache";
          ppuVar20 = &aCacheMode_30;
          goto LAB_0045ca48;
        }
      }
      else if ((uVar22 == 4) && (*piVar11 == 0x65646f6d)) {
        uVar22 = 0x87;
        ppuVar20 = &aOpenMode_29;
        local_40 = "access";
        uVar19 = uVar12 & 0x87;
LAB_0045ca48:
        pcVar21 = *ppuVar20;
        if (pcVar21 != (char *)0x0) {
          while ((sVar8 = strlen(pcVar21), uVar7 != ((uint)sVar8 & 0x3fffffff) ||
                 (iVar6 = memcmp(pcVar17,pcVar21,(long)(int)uVar7), iVar6 != 0))) {
            pcVar21 = ppuVar20[2];
            ppuVar20 = ppuVar20 + 2;
            if (pcVar21 == (char *)0x0) goto LAB_0045cb20;
          }
          uVar3 = *(uint *)(ppuVar20 + 1);
          if (uVar3 != 0) {
            if ((int)(uVar3 & 0xffffff7f) <= (int)uVar19) {
              uVar12 = uVar3 | ~uVar22 & uVar12;
              goto LAB_0045cacc;
            }
            uVar10 = sqlite3_mprintf("%s mode not allowed: %s",local_40,pcVar17);
            uVar13 = 3;
            goto LAB_0045c8f0;
          }
        }
LAB_0045cb20:
        uVar10 = sqlite3_mprintf("no such %s mode: %s",local_40,pcVar17);
        uVar13 = 1;
        goto LAB_0045c8f0;
      }
LAB_0045cacc:
      piVar11 = (int *)(pcVar17 + (int)(uVar7 + 1));
    } while ((char)*piVar11 != '\0');
    param_1 = local_48;
  }
LAB_0045c51c:
  iVar6 = sqlite3_initialize();
  if ((iVar6 == 0) && (vfsList != 0)) {
    lVar16 = vfsList;
    if (param_1 == (char *)0x0) {
LAB_0045c567:
      *param_4 = lVar16;
      uVar13 = 0;
      goto LAB_0045c56f;
    }
    do {
      iVar6 = strcmp(param_1,*(char **)(lVar16 + 0x18));
      if (iVar6 == 0) goto LAB_0045c567;
      plVar1 = (long *)(lVar16 + 0x10);
      lVar16 = *plVar1;
    } while (*plVar1 != 0);
  }
  *param_4 = 0;
  uVar10 = sqlite3_mprintf("no such vfs: %s",param_1);
  uVar13 = 1;
LAB_0045c8f0:
  *param_6 = uVar10;
  for (; (((__s[-1] != '\0' || (__s[-2] != '\0')) || (__s[-3] != '\0')) || (__s[-4] != '\0'));
      __s = __s + -1) {
  }
  pcVar17 = __s + -4;
  __s = (char *)0x0;
  sqlite3_free(pcVar17);
LAB_0045c56f:
  *param_3 = uVar12;
  *param_5 = __s;
  return uVar13;
}

