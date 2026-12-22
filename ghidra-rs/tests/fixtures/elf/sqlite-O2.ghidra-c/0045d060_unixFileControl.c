
undefined8 unixFileControl(long param_1,undefined4 param_2,uint *param_3)

{
  ushort uVar1;
  undefined4 uVar2;
  long *plVar3;
  ushort uVar4;
  int iVar5;
  uint uVar6;
  int iVar7;
  undefined8 uVar8;
  int *piVar9;
  char *pcVar10;
  long lVar11;
  long lVar12;
  long lVar13;
  long lVar14;
  char *pcVar15;
  long in_FS_OFFSET;
  short local_f8;
  undefined1 auStack_f6 [14];
  undefined1 local_e8 [16];
  undefined1 local_d8 [8];
  long local_d0;
  long local_a8;
  int local_a0;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  switch(param_2) {
  default:
    uVar8 = 0xc;
    break;
  case 1:
    *param_3 = (uint)*(byte *)(param_1 + 0x1c);
    uVar8 = 0;
    break;
  case 4:
    uVar6 = *(uint *)(param_1 + 0x20);
    goto LAB_0045d15b;
  case 5:
    lVar13 = *(long *)param_3;
    if (0 < *(int *)(param_1 + 0x48)) {
      iVar5 = (*(code *)PTR_fstat64_004db280)(*(undefined4 *)(param_1 + 0x18),local_d8);
      if (iVar5 != 0) {
        uVar8 = 0x70a;
        break;
      }
      lVar11 = lVar13 + -1 + (long)*(int *)(param_1 + 0x48);
      lVar11 = lVar11 - lVar11 % (long)*(int *)(param_1 + 0x48);
      if (local_a8 < lVar11) {
        lVar14 = (long)local_a0;
        local_a8 = local_a8 - local_a8 % lVar14;
        if (local_a8 < lVar11) {
          lVar12 = lVar14 + -1 + local_a8;
          do {
            if (lVar11 <= lVar12) {
              lVar12 = lVar11 + -1;
            }
            iVar5 = seekAndWriteFd(*(undefined4 *)(param_1 + 0x18),lVar12,"",1,param_1 + 0x20);
            if (iVar5 != 1) {
              uVar8 = 0x30a;
              goto LAB_0045d0b5;
            }
            lVar12 = lVar12 + lVar14;
          } while (lVar12 < lVar11 + -1 + lVar14);
        }
      }
    }
    if ((*(long *)(param_1 + 0x60) < 1) || (lVar13 <= *(long *)(param_1 + 0x50))) goto LAB_0045d15d;
    if (0 < *(int *)(param_1 + 0x48)) {
LAB_0045d2a7:
      if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
LAB_0045d45e:
        uVar8 = unixMapfile(param_1,lVar13);
        return uVar8;
      }
      goto LAB_0045d579;
    }
    uVar2 = *(undefined4 *)(param_1 + 0x18);
    do {
      iVar5 = (*(code *)PTR_ftruncate64_004db298)(uVar2,lVar13);
      if (-1 < iVar5) {
        if (iVar5 == 0) goto LAB_0045d2a7;
        break;
      }
      piVar9 = __errno_location();
    } while (*piVar9 == 4);
    piVar9 = __errno_location();
    iVar5 = *piVar9;
    *(int *)(param_1 + 0x20) = iVar5;
    pcVar15 = *(char **)(param_1 + 0x38);
    pcVar10 = strerror(iVar5);
    if (pcVar15 == (char *)0x0) {
      pcVar15 = "";
    }
    sqlite3_log(0x60a,"os_unix.c:%d: (%d) %s(%s) - %s",0x950e,iVar5,"ftruncate",pcVar15,pcVar10);
    uVar8 = 0x60a;
    break;
  case 6:
    *(uint *)(param_1 + 0x48) = *param_3;
    uVar8 = 0;
    break;
  case 10:
    uVar1 = *(ushort *)(param_1 + 0x1e);
    if ((int)*param_3 < 0) {
      *param_3 = uVar1 >> 2 & 1;
      uVar8 = 0;
    }
    else {
      uVar4 = uVar1 & 0xfffb;
      if (*param_3 != 0) {
        uVar4 = uVar1 | 4;
      }
      *(ushort *)(param_1 + 0x1e) = uVar4;
      uVar8 = 0;
    }
    break;
  case 0xc:
    lVar13 = sqlite3_mprintf(&DAT_004b7643,*(undefined8 *)(*(long *)(param_1 + 8) + 0x18));
    *(long *)param_3 = lVar13;
    uVar8 = 0;
    break;
  case 0xd:
    uVar1 = *(ushort *)(param_1 + 0x1e);
    if ((int)*param_3 < 0) {
      *param_3 = uVar1 >> 4 & 1;
      uVar8 = 0;
    }
    else {
      uVar4 = uVar1 & 0xffef;
      if (*param_3 != 0) {
        uVar4 = uVar1 | 0x10;
      }
      *(ushort *)(param_1 + 0x1e) = uVar4;
      uVar8 = 0;
    }
    break;
  case 0x10:
    iVar5 = *(int *)(*(long *)(param_1 + 8) + 8);
    iVar7 = sqlite3_initialize();
    if ((iVar7 != 0) || (lVar13 = sqlite3Malloc((long)iVar5), lVar13 == 0)) goto LAB_0045d15d;
    unixGetTempname(*(undefined4 *)(*(long *)(param_1 + 8) + 8),lVar13);
    uVar8 = 0;
    *(long *)param_3 = lVar13;
    break;
  case 0x12:
    lVar13 = DAT_004d9290;
    if (*(long *)param_3 < DAT_004d9290) {
      lVar13 = *(long *)param_3;
    }
    lVar11 = *(long *)(param_1 + 0x60);
    *(long *)param_3 = lVar11;
    if ((((-1 < lVar13) && (lVar11 != lVar13)) && (*(int *)(param_1 + 0x4c) == 0)) &&
       (*(long *)(param_1 + 0x60) = lVar13, 0 < *(long *)(param_1 + 0x50))) {
      if (*(long *)(param_1 + 0x68) != 0) {
        (*(code *)PTR_munmap_004db430)(*(long *)(param_1 + 0x68),*(undefined8 *)(param_1 + 0x58));
        *(undefined8 *)(param_1 + 0x68) = 0;
        *(undefined1 (*) [16])(param_1 + 0x50) = (undefined1  [16])0x0;
      }
      if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
        lVar13 = -1;
        goto LAB_0045d45e;
      }
      goto LAB_0045d579;
    }
    goto LAB_0045d15d;
  case 0x14:
    uVar6 = 0;
    if (*(long *)(param_1 + 0x10) != 0) {
      iVar5 = (*(code *)PTR_stat64_004db268)(*(undefined8 *)(param_1 + 0x38),local_d8);
      uVar6 = 1;
      if (iVar5 == 0) {
        *param_3 = (uint)(*(long *)(*(long *)(param_1 + 0x10) + 8) != local_d0);
        goto LAB_0045d15d;
      }
    }
LAB_0045d15b:
    *param_3 = uVar6;
LAB_0045d15d:
    uVar8 = 0;
    break;
  case 0x28:
    plVar3 = *(long **)(param_1 + 0x40);
    *param_3 = 0;
    if (plVar3 == (long *)0x0) goto LAB_0045d15d;
    auStack_f6 = SUB1614((undefined1  [16])0x0,2);
    local_f8 = 1;
    auStack_f6._6_8_ = 0x7b;
    local_e8 = ZEXT816(5);
    iVar5 = (*(code *)PTR_fcntl64_004db2b0)(*(undefined4 *)(*plVar3 + 0x18),5,&local_f8);
    uVar8 = 0xf0a;
    if (-1 < iVar5) {
      *param_3 = (uint)(local_f8 != 2);
      uVar8 = 0;
    }
  }
LAB_0045d0b5:
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return uVar8;
  }
LAB_0045d579:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

