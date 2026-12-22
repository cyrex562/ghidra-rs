
/* WARNING: Type propagation algorithm not settling */

ulong unixOpen(long param_1,char *param_2,undefined8 *param_3,uint param_4,uint *param_5)

{
  char cVar1;
  uint uVar2;
  uint uVar3;
  __pid_t _Var4;
  int iVar5;
  uint uVar6;
  int iVar7;
  long lVar8;
  undefined1 *puVar9;
  size_t sVar10;
  uint *puVar11;
  char *pcVar12;
  undefined8 uVar13;
  int *piVar14;
  long *plVar15;
  char *pcVar16;
  ulong uVar17;
  uint uVar18;
  undefined8 *puVar19;
  char *pcVar20;
  uint uVar21;
  long lVar22;
  char *pcVar23;
  uint uVar24;
  long in_FS_OFFSET;
  bool bVar25;
  byte bVar26;
  uint local_548;
  uint local_524;
  uint local_518;
  uint local_508;
  undefined4 local_504;
  undefined4 local_500;
  long local_4e8;
  long lStack_4e0;
  uint local_4d0;
  undefined4 local_4cc;
  undefined4 local_4c8;
  undefined1 local_458 [528];
  char local_248 [520];
  long local_40;
  
  bVar26 = 0;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  uVar21 = param_4 & 0x10;
  uVar2 = param_4 & 8;
  local_524 = 0;
  uVar3 = param_4 & 1;
  local_518 = param_4 & 2;
  uVar18 = param_4 & 0xfff00;
  uVar24 = param_4 & 4;
  if (uVar24 != 0) {
    local_524 = (uint)((uVar18 == 0x4000 || uVar18 == 0x800) || uVar18 == 0x80000);
  }
  _Var4 = getpid();
  if (_Var4 != randomnessPid) {
    randomnessPid = getpid();
    iVar5 = sqlite3_initialize();
    if (iVar5 == 0) {
      sqlite3Prng = 0;
    }
  }
  *param_3 = 0;
  param_3[0xe] = 0;
  puVar19 = (undefined8 *)((ulong)(param_3 + 1) & 0xfffffffffffffff8);
  for (uVar17 = (ulong)(((int)param_3 -
                        (int)(undefined8 *)((ulong)(param_3 + 1) & 0xfffffffffffffff8)) + 0x78U >> 3
                       ); uVar17 != 0; uVar17 = uVar17 - 1) {
    *puVar19 = 0;
    puVar19 = puVar19 + (ulong)bVar26 * -2 + 1;
  }
  pcVar23 = param_2;
  if (uVar18 == 0x100) {
    if (inodeList != (long *)0x0) {
      iVar5 = (*(code *)PTR_stat64_004db268)(param_2,&local_4e8);
      plVar15 = inodeList;
      if (iVar5 == 0) {
        for (; plVar15 != (long *)0x0; plVar15 = (long *)plVar15[8]) {
          if ((*plVar15 == local_4e8) && (plVar15[1] == lStack_4e0)) {
            piVar14 = (int *)plVar15[5];
            plVar15 = plVar15 + 5;
            if (piVar14 != (int *)0x0) goto LAB_00467831;
            break;
          }
        }
      }
    }
    goto LAB_00467a40;
  }
  uVar6 = uVar21;
  if (param_2 != (char *)0x0) {
    if (local_518 == 0) {
      if (uVar24 == 0) {
        if (uVar21 == 0) {
          uVar21 = 0x20000;
        }
        else {
          uVar21 = 0x20080;
          uVar6 = 0x20080;
        }
      }
      else if (uVar21 == 0) {
        uVar21 = 0x20040;
        uVar6 = 0;
      }
      else {
        uVar6 = 0x200c0;
        uVar21 = 0x200c0;
      }
    }
    else if (uVar24 == 0) {
      if (uVar21 == 0) {
        uVar21 = 0x20002;
        uVar6 = 0;
      }
      else {
        uVar21 = 0x20082;
        uVar6 = 0x20082;
      }
    }
    else if (uVar21 == 0) {
      uVar21 = 0x20042;
      uVar6 = 0;
    }
    else {
      uVar6 = 0x200c2;
      uVar21 = 0x200c2;
    }
    goto joined_r0x00468074;
  }
  uVar17 = unixGetTempname(*(undefined4 *)(param_1 + 8),local_248);
  if ((int)uVar17 != 0) goto LAB_004679bf;
  pcVar23 = local_248;
  if (local_518 == 0) {
    if (uVar24 != 0) {
      if (uVar21 == 0) {
        uVar6 = 0;
        uVar21 = 0x20040;
      }
      else {
        uVar21 = 0x200c0;
        uVar6 = 0x200c0;
      }
      goto joined_r0x00468074;
    }
    if (uVar21 == 0) {
      uVar21 = 0x20000;
    }
    else {
      uVar21 = 0x20080;
      uVar6 = 0x20080;
    }
joined_r0x00468191:
    if ((param_4 & 0x80800) != 0) goto LAB_00467b80;
    goto LAB_004676ed;
  }
  if (uVar24 != 0) {
    if (uVar21 == 0) {
      uVar6 = 0;
      uVar21 = 0x20042;
      goto joined_r0x00468074;
    }
    uVar6 = 0x200c2;
    uVar21 = 0x200c2;
    goto joined_r0x00468191;
  }
  if (uVar21 != 0) {
    uVar21 = 0x20082;
    uVar6 = 0x20082;
    goto joined_r0x00468191;
  }
  uVar21 = 0x20002;
  uVar6 = 0;
joined_r0x00468074:
  if ((param_4 & 0x80800) == 0) goto LAB_004676ed;
LAB_00467b80:
  sVar10 = strlen(pcVar23);
  iVar5 = ((uint)sVar10 & 0x3fffffff) - 1;
  lVar8 = (long)iVar5;
  pcVar12 = pcVar23 + lVar8;
LAB_00467ba4:
  cVar1 = *pcVar12;
  lVar22 = lVar8;
  if (cVar1 != '-') {
    do {
      lVar8 = lVar8 + -1;
      if ((iVar5 == 0) || (cVar1 == '.')) {
        iVar5 = robust_open(pcVar23,uVar21,0);
        if (iVar5 < 0) goto LAB_00467dd0;
        local_548 = param_4 & 0x40;
        uVar3 = uVar3 * 2;
        goto LAB_00467c05;
      }
      cVar1 = pcVar23[lVar8];
      iVar5 = iVar5 + -1;
    } while (cVar1 != '-');
    lVar22 = (long)iVar5;
  }
  uVar13 = __memcpy_chk(local_458,pcVar23,lVar8,0x201);
  local_458[lVar22] = 0;
  iVar5 = (*(code *)PTR_stat64_004db268)(uVar13,&local_4e8);
  if (iVar5 != 0) {
LAB_00468130:
    uVar17 = 0x70a;
    goto LAB_004679bf;
  }
  local_504 = local_4cc;
  local_500 = local_4c8;
LAB_00467ee8:
  local_508 = local_4d0 & 0x1ff;
  iVar5 = robust_open(pcVar23,uVar21,local_508);
  uVar3 = uVar3 * 2;
  if (-1 < iVar5) {
LAB_00467f0b:
    local_548 = param_4 & 0x40;
    if ((local_508 != 0) && ((param_4 & 0x80800) != 0)) {
      local_548 = param_4 & 0x40;
      iVar7 = (*(code *)PTR_geteuid_004db400)();
      if (iVar7 == 0) {
        (*(code *)PTR_fchown_004db3e8)(iVar5,local_504,local_500);
      }
    }
LAB_00467c05:
    if (param_5 != (uint *)0x0) {
LAB_00467892:
      *param_5 = param_4;
    }
    piVar14 = (int *)param_3[6];
    if (piVar14 != (int *)0x0) {
LAB_004678a3:
      *piVar14 = iVar5;
      piVar14[1] = param_4 & 3;
    }
    if (uVar2 != 0) {
LAB_004678be:
      (*(code *)PTR_unlink_004db388)(pcVar23);
      uVar3 = uVar3 | 0x20;
    }
LAB_004678db:
    if (uVar18 != 0x100) {
      uVar3 = uVar3 | 0x80;
    }
    goto LAB_004678ea;
  }
LAB_00467de8:
  puVar11 = (uint *)__errno_location();
  uVar3 = *puVar11;
  if ((local_524 == 0) || (uVar3 != 0xd)) {
LAB_00467e03:
    if (((local_518 != 0) && (uVar3 != 0x15)) &&
       (iVar5 = robust_open(pcVar23,uVar6 & 0xffffffbd | 0x20000,local_508), -1 < iVar5)) {
      uVar3 = 2;
      param_4 = param_4 & 0xfffffff9 | 1;
      goto LAB_00467f0b;
    }
    sqlite3_log(0xe,"%s at line %d of [%.10s]","cannot open file",0x9e07,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    uVar3 = *puVar11;
    pcVar12 = strerror(uVar3);
    if (pcVar23 == (char *)0x0) {
      pcVar23 = "";
    }
    sqlite3_log(0xe,"os_unix.c:%d: (%d) %s(%s) - %s",0x9e07,uVar3,&DAT_004b7cab,pcVar23,pcVar12);
    uVar3 = 0xe;
  }
  else {
    iVar5 = (*(code *)PTR_access_004db238)(pcVar23,0);
    if (iVar5 == 0) {
      uVar3 = *puVar11;
      goto LAB_00467e03;
    }
    pcVar12 = "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a";
    sqlite3_log(0xe,"%s at line %d of [%.10s]","cannot open file",0x9e07);
    uVar3 = *puVar11;
    pcVar20 = (char *)(ulong)uVar3;
    pcVar16 = strerror(uVar3);
    if (pcVar23 == (char *)0x0) {
      pcVar23 = "";
    }
    else {
      pcVar12 = pcVar20;
    }
    sqlite3_log(0xe,"os_unix.c:%d: (%d) %s(%s) - %s",0x9e07,uVar3,&DAT_004b7cab,pcVar23,pcVar16,
                pcVar12);
    uVar3 = 0x608;
  }
  goto LAB_00467d76;
  while( true ) {
    plVar15 = (long *)(piVar14 + 2);
    piVar14 = *(int **)(piVar14 + 2);
    if (piVar14 == (int *)0x0) break;
LAB_00467831:
    if ((param_4 & 3) == piVar14[1]) {
      iVar5 = *piVar14;
      *plVar15 = *(long *)(piVar14 + 2);
      goto LAB_00467843;
    }
  }
LAB_00467a40:
  iVar5 = sqlite3_initialize();
  if ((iVar5 != 0) || (piVar14 = (int *)sqlite3Malloc(0x10), piVar14 == (int *)0x0)) {
    uVar17 = 7;
    goto LAB_004679bf;
  }
  iVar5 = -1;
LAB_00467843:
  param_3[6] = piVar14;
  uVar6 = local_518 | 0x40;
  if (uVar24 == 0) {
    uVar6 = local_518;
  }
  if (uVar21 == 0) {
    uVar21 = uVar6 | 0x20000;
  }
  else {
    uVar6 = uVar6 | 0x20080;
    uVar21 = uVar6;
  }
  if (iVar5 < 0) {
    if ((param_4 & 0x80800) != 0) {
      if (param_2 != (char *)0x0) goto LAB_00467b80;
      pcVar23 = (char *)0x0;
      pcVar12 = &DAT_ffffffffffffffff;
      iVar5 = -1;
      lVar8 = -1;
      goto LAB_00467ba4;
    }
LAB_004676ed:
    if (uVar2 != 0) {
      iVar5 = robust_open(pcVar23,uVar21,0x180);
      if (iVar5 < 0) {
        local_500 = 0;
        local_504 = 0;
        local_508 = 0x180;
        goto LAB_00467de8;
      }
      local_548 = param_4 & 0x40;
      uVar3 = uVar3 * 2;
      if (param_5 == (uint *)0x0) {
        piVar14 = (int *)param_3[6];
        if (piVar14 == (int *)0x0) goto LAB_004678be;
        goto LAB_004678a3;
      }
      *param_5 = param_4;
      piVar14 = (int *)param_3[6];
      if (piVar14 != (int *)0x0) goto LAB_004678a3;
      goto LAB_004678be;
    }
    if ((param_4 & 0x40) == 0) {
      iVar5 = robust_open(pcVar23,uVar21,0);
      if (iVar5 < 0) {
LAB_00467dd0:
        local_500 = 0;
        local_504 = 0;
        local_508 = 0;
        goto LAB_00467de8;
      }
      uVar3 = uVar3 * 2;
      if (param_5 != (uint *)0x0) {
        *param_5 = param_4;
      }
      piVar14 = (int *)param_3[6];
      local_548 = 0;
      if (piVar14 != (int *)0x0) goto LAB_004678a3;
    }
    else {
      lVar8 = sqlite3_uri_parameter(pcVar23,"modeof");
      if (lVar8 != 0) {
        iVar5 = (*(code *)PTR_stat64_004db268)(lVar8,&local_4e8);
        if (iVar5 != 0) goto LAB_00468130;
        local_504 = local_4cc;
        local_500 = local_4c8;
        goto LAB_00467ee8;
      }
      iVar5 = robust_open(pcVar23,uVar21,0);
      if (iVar5 < 0) goto LAB_00467dd0;
      uVar3 = uVar3 * 2;
      if (param_5 != (uint *)0x0) {
        *param_5 = param_4;
      }
      piVar14 = (int *)param_3[6];
      local_548 = 0x40;
      if (piVar14 != (int *)0x0) goto LAB_004678a3;
      local_548 = 0x40;
    }
    goto LAB_004678db;
  }
  local_548 = param_4 & 0x40;
  uVar3 = uVar3 * 2;
  if (param_5 != (uint *)0x0) goto LAB_00467892;
  piVar14 = (int *)param_3[6];
  if (piVar14 != (int *)0x0) goto LAB_004678a3;
  if (uVar2 != 0) goto LAB_004678be;
LAB_004678ea:
  uVar13 = DAT_004d9288;
  param_3[1] = param_1;
  param_3[7] = param_2;
  param_3[0xc] = uVar13;
  uVar3 = local_524 << 3 | uVar3;
  *(int *)(param_3 + 3) = iVar5;
  pcVar23 = (char *)0x0;
  if (local_548 != 0) {
    pcVar23 = param_2;
    uVar3 = uVar3 | 0x40;
  }
  *(ushort *)((long)param_3 + 0x1e) = (ushort)uVar3;
  lVar8 = sqlite3_uri_parameter(pcVar23,&DAT_004b7c94);
  if ((lVar8 == 0) || (cVar1 = getSafetyLevel(lVar8,1,1), cVar1 != '\0')) {
    *(ushort *)((long)param_3 + 0x1e) = (ushort)uVar3 | 0x10;
  }
  iVar7 = strcmp(*(char **)(param_1 + 0x18),"unix-excl");
  if (iVar7 == 0) {
    *(ushort *)((long)param_3 + 0x1e) = *(ushort *)((long)param_3 + 0x1e) | 1;
  }
  if ((uVar3 & 0x80) != 0) {
    puVar9 = nolockIoMethods;
LAB_004679aa:
    *(undefined4 *)(param_3 + 4) = 0;
    *param_3 = puVar9;
    verifyDbFile(param_3);
    uVar17 = 0;
    goto LAB_004679bf;
  }
  puVar9 = (undefined1 *)(*(code *)**(undefined8 **)(param_1 + 0x20))(param_2,param_3);
  if (puVar9 == posixIoMethods) {
    iVar7 = (*(code *)PTR_fstat64_004db280)(*(undefined4 *)(param_3 + 3),&local_4e8);
    plVar15 = inodeList;
    if (iVar7 == 0) {
      for (; plVar15 != (long *)0x0; plVar15 = (long *)plVar15[8]) {
        if (local_4e8 == *plVar15 && lStack_4e0 == plVar15[1]) {
          *(int *)(plVar15 + 6) = (int)plVar15[6] + 1;
          goto LAB_00467b04;
        }
      }
      iVar7 = sqlite3_initialize();
      if ((iVar7 == 0) && (plVar15 = (long *)sqlite3Malloc(0x50), plVar15 != (long *)0x0)) {
        *(undefined1 (*) [16])(plVar15 + 2) = (undefined1  [16])0x0;
        *plVar15 = local_4e8;
        plVar15[1] = lStack_4e0;
        bVar25 = DAT_004d9164 != '\0';
        *(undefined1 (*) [16])(plVar15 + 4) = (undefined1  [16])0x0;
        *(undefined1 (*) [16])(plVar15 + 6) = (undefined1  [16])0x0;
        *(undefined1 (*) [16])(plVar15 + 8) = (undefined1  [16])0x0;
        if (bVar25) {
          plVar15[2] = 8;
        }
        *(undefined4 *)(plVar15 + 6) = 1;
        plVar15[8] = (long)inodeList;
        if (inodeList != (long *)0x0) {
          inodeList[9] = (long)plVar15;
        }
        inodeList = plVar15;
LAB_00467b04:
        param_3[2] = plVar15;
        goto LAB_004679aa;
      }
      uVar3 = 7;
    }
    else {
      piVar14 = __errno_location();
      *(int *)(param_3 + 4) = *piVar14;
      uVar3 = 10;
    }
    robust_close(param_3,iVar5,0x9c05);
    *(undefined4 *)(param_3 + 4) = 0;
  }
  else {
    if (puVar9 != dotlockIoMethods) goto LAB_004679aa;
    sVar10 = strlen(param_2);
    iVar7 = sqlite3_initialize();
    if (iVar7 == 0) {
      iVar7 = (int)sVar10 + 6;
      lVar8 = sqlite3Malloc((long)iVar7);
      if (lVar8 != 0) {
        sqlite3_snprintf(iVar7,lVar8,"%s.lock",param_2);
        param_3[5] = lVar8;
        goto LAB_004679aa;
      }
    }
    param_3[5] = 0;
    *(undefined4 *)(param_3 + 4) = 0;
    robust_close(param_3,iVar5,0x9c5a);
    uVar3 = 7;
  }
LAB_00467d76:
  sqlite3_free(param_3[6]);
  uVar17 = (ulong)uVar3;
LAB_004679bf:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar17;
}

