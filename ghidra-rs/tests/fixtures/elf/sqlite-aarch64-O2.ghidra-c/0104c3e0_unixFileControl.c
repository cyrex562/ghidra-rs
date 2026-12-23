
ulong unixFileControl(long param_1,undefined4 param_2,uint *param_3)

{
  char *pcVar1;
  undefined4 uVar2;
  int iVar3;
  int iVar4;
  undefined8 uVar5;
  long lVar6;
  __off64_t _Var7;
  int *piVar8;
  char *pcVar9;
  uint uVar10;
  long lVar11;
  long lVar12;
  ulong uVar13;
  char *pcVar14;
  long lVar15;
  undefined8 local_e0;
  long lStack_d8;
  undefined8 uStack_d0;
  undefined8 uStack_c8;
  long local_b0;
  int local_a8;
  
  lVar6 = DAT_01118678;
  uVar13 = 0xc;
  switch(param_2) {
  case 1:
    uVar10 = (uint)*(byte *)(param_1 + 0x1c);
    break;
  default:
    goto switchD_0104c424_caseD_2;
  case 4:
    uVar10 = *(uint *)(param_1 + 0x20);
    break;
  case 5:
    lVar6 = *(long *)param_3;
    if (0 < *(int *)(param_1 + 0x48)) {
      iVar3 = (*(code *)PTR_fstat64_01118790)(*(undefined4 *)(param_1 + 0x18),&local_e0);
      if (iVar3 != 0) {
        return 0x70a;
      }
      lVar11 = (long)*(int *)(param_1 + 0x48);
      lVar12 = 0;
      if (lVar11 != 0) {
        lVar12 = (lVar6 + lVar11 + -1) / lVar11;
      }
      if (local_b0 < lVar12 * lVar11) {
        lVar15 = (long)local_a8;
        lVar11 = lVar12 * lVar11 + -1;
        lVar12 = 0;
        if (lVar15 != 0) {
          lVar12 = local_b0 / lVar15;
        }
        for (lVar12 = local_b0 + lVar15 + ~(local_b0 - lVar12 * lVar15); lVar12 < lVar11 + lVar15;
            lVar12 = lVar12 + lVar15) {
          iVar3 = *(int *)(param_1 + 0x18);
          if (lVar11 <= lVar12) {
            lVar12 = lVar11;
          }
          while( true ) {
            _Var7 = lseek64(iVar3,lVar12,0);
            if (_Var7 < 0) {
              piVar8 = __errno_location();
              *(int *)(param_1 + 0x20) = *piVar8;
              return 0x30a;
            }
            iVar4 = (*(code *)PTR_write_01118820)(iVar3,"",1);
            if (-1 < iVar4) break;
            piVar8 = __errno_location();
            if (*piVar8 != 4) {
              *(int *)(param_1 + 0x20) = *piVar8;
              return 0x30a;
            }
          }
          if (iVar4 != 1) {
            return 0x30a;
          }
        }
      }
    }
    if ((0 < *(long *)(param_1 + 0x60)) && (*(long *)(param_1 + 0x50) < lVar6)) {
      if (0 < *(int *)(param_1 + 0x48)) {
LAB_0104c768:
        uVar13 = unixMapfile(param_1,lVar6);
        return uVar13 & 0xffffffff;
      }
      uVar2 = *(undefined4 *)(param_1 + 0x18);
      do {
        iVar3 = (*(code *)PTR_ftruncate64_011187a8)(uVar2,lVar6);
        if (-1 < iVar3) {
          if (iVar3 == 0) goto LAB_0104c768;
          piVar8 = __errno_location();
          iVar3 = *piVar8;
          break;
        }
        piVar8 = __errno_location();
        iVar3 = *piVar8;
      } while (iVar3 == 4);
      pcVar14 = *(char **)(param_1 + 0x38);
      *(int *)(param_1 + 0x20) = iVar3;
      pcVar9 = strerror(iVar3);
      pcVar1 = "";
      if (pcVar14 != (char *)0x0) {
        pcVar1 = pcVar14;
      }
      sqlite3_log(0x60a,"os_unix.c:%d: (%d) %s(%s) - %s",0x950e,iVar3,"ftruncate",pcVar1,pcVar9);
      return 0x60a;
    }
    goto LAB_0104c778;
  case 6:
    *(uint *)(param_1 + 0x48) = *param_3;
    return 0;
  case 10:
    if (-1 < (int)*param_3) {
      if (*param_3 == 0) {
        *(ushort *)(param_1 + 0x1e) = *(ushort *)(param_1 + 0x1e) & 0xfffb;
        return 0;
      }
      *(ushort *)(param_1 + 0x1e) = *(ushort *)(param_1 + 0x1e) | 4;
      return 0;
    }
    uVar10 = *(ushort *)(param_1 + 0x1e) >> 2 & 1;
    break;
  case 0xc:
    uVar5 = sqlite3_mprintf("%s",*(undefined8 *)(*(long *)(param_1 + 8) + 0x18));
    *(undefined8 *)param_3 = uVar5;
    return 0;
  case 0xd:
    if (-1 < (int)*param_3) {
      if (*param_3 == 0) {
        *(ushort *)(param_1 + 0x1e) = *(ushort *)(param_1 + 0x1e) & 0xffef;
        return 0;
      }
      *(ushort *)(param_1 + 0x1e) = *(ushort *)(param_1 + 0x1e) | 0x10;
      return 0;
    }
    uVar10 = *(ushort *)(param_1 + 0x1e) >> 4 & 1;
    break;
  case 0x10:
    iVar3 = *(int *)(*(long *)(param_1 + 8) + 8);
    iVar4 = sqlite3_initialize();
    if ((iVar4 == 0) && (lVar6 = sqlite3Malloc((long)iVar3), lVar6 != 0)) {
      unixGetTempname(*(undefined4 *)(*(long *)(param_1 + 8) + 8),lVar6);
      *(long *)param_3 = lVar6;
      return 0;
    }
    goto LAB_0104c778;
  case 0x12:
    lVar12 = *(long *)param_3;
    lVar11 = *(long *)(param_1 + 0x60);
    *(long *)param_3 = lVar11;
    if (lVar6 <= lVar12) {
      lVar12 = lVar6;
    }
    if (lVar12 < 0) {
      return 0;
    }
    if (lVar12 == lVar11) {
      return 0;
    }
    if (*(int *)(param_1 + 0x4c) == 0) {
      *(long *)(param_1 + 0x60) = lVar12;
      if (0 < *(long *)(param_1 + 0x50)) {
        if (*(long *)(param_1 + 0x68) != 0) {
          (*(code *)PTR_munmap_01118940)(*(long *)(param_1 + 0x68),*(undefined8 *)(param_1 + 0x58));
          *(undefined8 *)(param_1 + 0x68) = 0;
          *(long *)(param_1 + 0x50) = 0;
          *(undefined8 *)(param_1 + 0x58) = 0;
        }
        uVar13 = unixMapfile(param_1,0xffffffffffffffff);
        return uVar13;
      }
    }
    goto LAB_0104c778;
  case 0x14:
    uVar10 = 0;
    if (*(long *)(param_1 + 0x10) != 0) {
      iVar3 = (*(code *)PTR_stat64_01118778)(*(undefined8 *)(param_1 + 0x38),&local_e0);
      if (iVar3 == 0) {
        uVar10 = (uint)(lStack_d8 != *(long *)(*(long *)(param_1 + 0x10) + 8));
      }
      else {
        uVar10 = 1;
      }
    }
    break;
  case 0x28:
    *param_3 = 0;
    if (*(long **)(param_1 + 0x40) != (long *)0x0) {
      uStack_c8 = 0;
      local_e0 = 1;
      uStack_d0 = 5;
      lStack_d8 = 0x7b;
      iVar3 = (*(code *)PTR_fcntl64_011187c0)
                        (*(undefined4 *)(**(long **)(param_1 + 0x40) + 0x18),5,&local_e0);
      if (iVar3 < 0) {
        return 0xf0a;
      }
      *param_3 = (uint)((short)local_e0 != 2);
      return 0;
    }
LAB_0104c778:
    uVar13 = 0;
switchD_0104c424_caseD_2:
    return uVar13;
  }
  *param_3 = uVar10;
  return 0;
}

