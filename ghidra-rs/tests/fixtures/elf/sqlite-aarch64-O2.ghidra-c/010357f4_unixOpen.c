
undefined8 unixOpen(long param_1,c_char *param_2,undefined8 *param_3,uint param_4,uint *param_5)

{
  uint uVar1;
  c_char *pcVar2;
  bool bVar3;
  undefined *puVar4;
  char cVar5;
  __pid_t _Var6;
  int iVar7;
  int iVar8;
  int *piVar9;
  long lVar10;
  undefined1 *puVar11;
  usize uVar12;
  char *pcVar13;
  undefined8 uVar14;
  int *piVar15;
  long *plVar16;
  char *pcVar17;
  ulong uVar18;
  uint uVar19;
  char *pcVar20;
  ushort uVar21;
  uint uVar22;
  c_char *pcVar23;
  undefined4 uVar24;
  undefined4 uVar25;
  uint uVar26;
  long local_508;
  long lStack_500;
  u8 uStack_301;
  long local_300;
  long lStack_2f8;
  uint local_2f0;
  undefined4 local_2e8;
  undefined4 local_2e4;
  long local_f0;
  long lStack_e8;
  uint local_e0;
  undefined4 local_d8;
  undefined4 uStack_d4;
  
  iVar7 = randomnessPid;
  uVar1 = param_4 & 0xfff00;
  if (((param_4 >> 2 & 1) == 0) ||
     (((bVar3 = true, uVar1 != 0x800 && (uVar1 != 0x4000)) && (uVar1 != 0x80000)))) {
    bVar3 = false;
  }
  _Var6 = getpid();
  if (iVar7 != _Var6) {
    randomnessPid = getpid();
    iVar7 = sqlite3_initialize();
    if (iVar7 == 0) {
      sqlite3Prng = 0;
    }
  }
  param_3[0xe] = 0;
  param_3[3] = 0;
  param_3[2] = 0;
  param_3[5] = 0;
  param_3[4] = 0;
  param_3[7] = 0;
  param_3[6] = 0;
  param_3[9] = 0;
  param_3[8] = 0;
  param_3[0xb] = 0;
  param_3[10] = 0;
  param_3[0xd] = 0;
  param_3[0xc] = 0;
  param_3[1] = 0;
  *param_3 = 0;
  if (uVar1 == 0x100) {
    if (inodeList != (long *)0x0) {
      iVar7 = (*(code *)PTR_stat64_01118778)(param_2,&local_508);
      plVar16 = inodeList;
      if (iVar7 == 0) {
        for (; plVar16 != (long *)0x0; plVar16 = (long *)plVar16[8]) {
          if ((*plVar16 == local_508) && (plVar16[1] == lStack_500)) {
            plVar16 = plVar16 + 5;
            piVar9 = (int *)*plVar16;
            if (piVar9 != (int *)0x0) {
              if (piVar9[1] != (param_4 & 3)) goto LAB_01035b60;
              goto LAB_01035b7c;
            }
            break;
          }
        }
      }
    }
LAB_010358a4:
    iVar7 = sqlite3_initialize();
    if ((iVar7 != 0) || (piVar9 = (int *)sqlite3Malloc(0x10), piVar9 == (int *)0x0)) {
      return 7;
    }
    iVar7 = -1;
    goto LAB_01035914;
  }
  if (param_2 != (c_char *)0x0) {
    iVar7 = -1;
    goto LAB_01035918;
  }
  pcVar23 = (c_char *)&local_508;
  uVar14 = unixGetTempname(*(undefined4 *)(param_1 + 8),&local_508);
  if ((int)uVar14 != 0) {
    return uVar14;
  }
  iVar7 = -1;
  goto LAB_0103591c;
  while (piVar9[1] != (param_4 & 3)) {
LAB_01035b60:
    piVar15 = piVar9;
    piVar9 = *(int **)(piVar15 + 2);
    if (piVar9 == (int *)0x0) goto LAB_010358a4;
  }
  plVar16 = (long *)(piVar15 + 2);
LAB_01035b7c:
  *plVar16 = *(long *)(piVar9 + 2);
  iVar7 = *piVar9;
LAB_01035914:
  param_3[6] = piVar9;
LAB_01035918:
  pcVar23 = param_2;
LAB_0103591c:
  uVar19 = param_4 & 1;
  uVar22 = param_4;
  if (iVar7 < 0) {
    if ((param_4 & 0x80800) == 0) {
      if ((param_4 & 8) == 0) {
        if (((param_4 >> 6 & 1) != 0) &&
           (lVar10 = sqlite3_uri_parameter(pcVar23,"modeof"), lVar10 != 0)) {
          uVar14 = (*(code *)PTR_stat64_01118778)(lVar10,&local_300);
          if ((int)uVar14 == 0) {
            local_e0 = local_2f0;
            local_d8 = local_2e8;
            uStack_d4 = local_2e4;
LAB_01035d50:
            uVar26 = local_e0 & 0x1ff;
            uVar24 = local_d8;
            uVar25 = uStack_d4;
          }
          else {
LAB_01035c60:
            uVar26 = 0;
            uVar14 = 0x70a;
            uVar24 = 0;
            uVar25 = 0;
          }
          goto LAB_01035d54;
        }
        uVar25 = 0;
        uVar24 = 0;
        uVar26 = 0;
      }
      else {
        uVar25 = 0;
        uVar24 = 0;
        uVar26 = 0x180;
      }
    }
    else {
      if (pcVar23 == (c_char *)0x0) {
        uVar18 = 0;
      }
      else {
        uVar12 = strlen(pcVar23);
        uVar18 = uVar12 & 0x3fffffff;
      }
      do {
        uVar12 = uVar18 - 1;
        if (pcVar23[uVar12] == 0x2d) {
          memcpyFast((____u8)&local_300,pcVar23,uVar12);
          (&uStack_301)[uVar18] = 0;
          uVar14 = (*(code *)PTR_stat64_01118778)(&local_300,&local_f0);
          if ((int)uVar14 == 0) goto LAB_01035d50;
          goto LAB_01035c60;
        }
        uVar26 = 0;
        if (uVar12 == 0) {
          uVar14 = 0;
          uVar24 = 0;
          uVar25 = 0;
          break;
        }
        uVar24 = 0;
        uVar25 = 0;
        uVar14 = 0;
        uVar18 = uVar12;
      } while (pcVar23[uVar12] != 0x2e);
LAB_01035d54:
      if ((int)uVar14 != 0) {
        return uVar14;
      }
    }
    uVar19 = (param_4 & 0x10) << 3;
    iVar7 = robust_open(pcVar23,uVar19 | (param_4 & 4) << 4 | param_4 & 2 | 0x8000,uVar26);
    if (-1 < iVar7) {
      uVar19 = param_4 & 1;
joined_r0x01035e78:
      if (((uVar26 != 0) && ((param_4 & 0x80800) != 0)) &&
         (iVar8 = (*(code *)PTR_geteuid_01118910)(), iVar8 == 0)) {
        (*(code *)PTR_fchown_011188f8)(iVar7,uVar24,uVar25);
      }
      goto LAB_01035928;
    }
    piVar9 = __errno_location();
    if (((!bVar3) || (*piVar9 != 0xd)) ||
       (iVar7 = (*(code *)PTR_access_01118748)(pcVar23,0), iVar7 == 0)) {
      uVar14 = 0xe;
      if (((param_4 & 2) != 0) && (*piVar9 != 0x15)) {
        iVar7 = robust_open(0xe,pcVar23,uVar19 | 0x8000,uVar26);
        if (-1 < iVar7) {
          uVar19 = 1;
          uVar22 = param_4 & 0xfffffff8 | 1;
          goto joined_r0x01035e78;
        }
        uVar14 = 0xe;
      }
    }
    else {
      uVar14 = 0x608;
    }
    sqlite3_log(uVar14,0xe,"%s at line %d of [%.10s]","cannot open file",0x9e07,&DAT_01004379);
    iVar7 = *piVar9;
    pcVar17 = strerror(iVar7);
    pcVar2 = (c_char *)0x100607c;
    if (pcVar23 != (c_char *)0x0) {
      pcVar2 = pcVar23;
    }
    sqlite3_log(0xe,"os_unix.c:%d: (%d) %s(%s) - %s",0x9e07,iVar7,&DAT_01002eeb,pcVar2,pcVar17);
  }
  else {
LAB_01035928:
    if (param_5 != (uint *)0x0) {
      *param_5 = uVar22;
    }
    piVar9 = (int *)param_3[6];
    if (piVar9 != (int *)0x0) {
      *piVar9 = iVar7;
      piVar9[1] = uVar22 & 3;
    }
    if ((param_4 & 8) != 0) {
      (*(code *)PTR_unlink_01118898)(pcVar23);
    }
    *(int *)(param_3 + 3) = iVar7;
    param_3[1] = param_1;
    uVar26 = (param_4 & 8) << 2;
    if (uVar19 != 0) {
      uVar26 = (param_4 & 8) << 2 | 2;
    }
    param_3[7] = param_2;
    if (uVar1 != 0x100) {
      uVar26 = uVar26 | 0x80;
    }
    uVar1 = uVar26 | 8;
    if (!bVar3) {
      uVar1 = uVar26;
    }
    uVar21 = (ushort)uVar1 | (ushort)(uVar22 & 0x40);
    *(ushort *)((long)param_3 + 0x1e) = uVar21;
    pcVar23 = (c_char *)0x0;
    if ((uVar22 & 0x40) != 0) {
      pcVar23 = param_2;
    }
    param_3[0xc] = DAT_01118670;
    lVar10 = sqlite3_uri_parameter(pcVar23,&DAT_010010da);
    if ((lVar10 == 0) || (cVar5 = getSafetyLevel(lVar10,1,1), cVar5 != '\0')) {
      uVar21 = uVar21 | 0x10;
      *(ushort *)((long)param_3 + 0x1e) = uVar21;
    }
    iVar8 = strcmp(*(char **)(param_1 + 0x18),"unix-excl");
    if (iVar8 == 0) {
      *(ushort *)((long)param_3 + 0x1e) = uVar21 | 1;
    }
    if (0x7f < uVar1) {
      puVar11 = nolockIoMethods;
LAB_01035b00:
      *param_3 = puVar11;
      *(undefined4 *)(param_3 + 4) = 0;
      verifyDbFile(param_3);
      return 0;
    }
    puVar11 = (undefined1 *)(*(code *)**(undefined8 **)(param_1 + 0x20))(param_2,param_3);
    if (puVar11 != posixIoMethods) {
      if (puVar11 != dotlockIoMethods) goto LAB_01035b00;
      uVar12 = strlen(param_2);
      iVar8 = sqlite3_initialize();
      if (iVar8 == 0) {
        iVar8 = (int)uVar12 + 6;
        lVar10 = sqlite3Malloc((long)iVar8);
        if (lVar10 != 0) {
          sqlite3_snprintf(iVar8,lVar10,"%s.lock",param_2);
          puVar11 = dotlockIoMethods;
          param_3[5] = lVar10;
          goto LAB_01035b00;
        }
      }
      *(undefined4 *)(param_3 + 4) = 0;
      puVar4 = PTR_close_01118730;
      param_3[5] = 0;
      iVar7 = (*(code *)puVar4)(iVar7);
      if (iVar7 != 0) {
        pcVar20 = (char *)param_3[7];
        piVar9 = __errno_location();
        iVar7 = *piVar9;
        pcVar13 = strerror(iVar7);
        pcVar17 = "";
        if (pcVar20 != (char *)0x0) {
          pcVar17 = pcVar20;
        }
        sqlite3_log(0x100a,"os_unix.c:%d: (%d) %s(%s) - %s",0x9c5a,iVar7,"close",pcVar17,pcVar13);
      }
      uVar14 = 7;
      lVar10 = param_3[6];
      goto joined_r0x01035fb4;
    }
    iVar8 = (*(code *)PTR_fstat64_01118790)(*(undefined4 *)(param_3 + 3),&local_300);
    if (iVar8 == 0) {
      lStack_e8 = lStack_2f8;
      local_f0 = local_300;
      for (plVar16 = inodeList; plVar16 != (long *)0x0; plVar16 = (long *)plVar16[8]) {
        if (local_300 == *plVar16 && lStack_2f8 == plVar16[1]) {
          *(int *)(plVar16 + 6) = (int)plVar16[6] + 1;
          goto LAB_01035f2c;
        }
      }
      iVar8 = sqlite3_initialize();
      if ((iVar8 == 0) && (plVar16 = (long *)sqlite3Malloc(0x50), plVar16 != (long *)0x0)) {
        plVar16[3] = 0;
        plVar16[2] = 0;
        plVar16[7] = 0;
        plVar16[6] = 0;
        plVar16[9] = 0;
        plVar16[8] = 0;
        plVar16[5] = 0;
        plVar16[4] = 0;
        plVar16[1] = lStack_e8;
        *plVar16 = local_f0;
        if (DAT_0111854c != '\0') {
          plVar16[2] = 8;
        }
        *(undefined4 *)(plVar16 + 6) = 1;
        plVar16[8] = (long)inodeList;
        plVar16[9] = 0;
        if (inodeList != (long *)0x0) {
          inodeList[9] = (long)plVar16;
        }
        inodeList = plVar16;
LAB_01035f2c:
        param_3[2] = plVar16;
        puVar11 = posixIoMethods;
        goto LAB_01035b00;
      }
      uVar14 = 7;
    }
    else {
      piVar9 = __errno_location();
      uVar14 = 10;
      *(int *)(param_3 + 4) = *piVar9;
    }
    iVar7 = (*(code *)PTR_close_01118730)(iVar7);
    if (iVar7 != 0) {
      pcVar20 = (char *)param_3[7];
      piVar9 = __errno_location();
      iVar7 = *piVar9;
      pcVar13 = strerror(iVar7);
      pcVar17 = "";
      if (pcVar20 != (char *)0x0) {
        pcVar17 = pcVar20;
      }
      sqlite3_log(0x100a,"os_unix.c:%d: (%d) %s(%s) - %s",0x9c05,iVar7,"close",pcVar17,pcVar13);
    }
    *(undefined4 *)(param_3 + 4) = 0;
  }
  lVar10 = param_3[6];
joined_r0x01035fb4:
  if (lVar10 != 0) {
    if (sqlite3Config != 0) {
      iVar7 = (*DAT_01118580)(lVar10);
      sqlite3Stat = sqlite3Stat - iVar7;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar10);
  }
  return uVar14;
}

