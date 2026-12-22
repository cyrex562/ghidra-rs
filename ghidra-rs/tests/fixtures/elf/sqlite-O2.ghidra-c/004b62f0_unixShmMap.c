
ulong unixShmMap(long param_1,int param_2,int param_3,int param_4,undefined8 *param_5,
                undefined8 param_6)

{
  long *plVar1;
  ushort uVar2;
  long lVar3;
  char cVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  uint uVar8;
  int *piVar9;
  char *pcVar10;
  ulong uVar11;
  undefined1 *puVar12;
  void *__s;
  undefined1 (*pauVar13) [16];
  long *__s_00;
  undefined8 *puVar14;
  char *pcVar15;
  int iVar16;
  uint uVar17;
  long lVar18;
  uint uVar19;
  long lVar20;
  size_t sVar21;
  long in_FS_OFFSET;
  undefined1 local_dc [4];
  undefined1 local_d8 [24];
  uint local_c0;
  undefined4 local_bc;
  undefined4 local_b8;
  long local_a8;
  long local_40;
  
  lVar18 = (long)param_2;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  iVar5 = (*(code *)PTR_unixGetpagesize_004db460)();
  iVar16 = iVar5 >> 0xf;
  if (iVar5 < 0x8000) {
    iVar16 = 1;
  }
  if (*(undefined8 **)(param_1 + 0x40) == (undefined8 *)0x0) {
    iVar5 = sqlite3_initialize();
    if ((iVar5 != 0) ||
       (pauVar13 = (undefined1 (*) [16])sqlite3Malloc(0x18), pauVar13 == (undefined1 (*) [16])0x0))
    {
LAB_004b66ac:
      uVar11 = 7;
      goto LAB_004b6398;
    }
    *(undefined8 *)pauVar13[1] = 0;
    *pauVar13 = (undefined1  [16])0x0;
    lVar20 = *(long *)(param_1 + 0x10);
    __s_00 = *(long **)(lVar20 + 0x38);
    if (__s_00 != (long *)0x0) {
LAB_004b66f1:
      *(long **)*pauVar13 = __s_00;
      *(int *)(__s_00 + 6) = (int)__s_00[6] + 1;
      *(undefined1 (**) [16])(param_1 + 0x40) = pauVar13;
      *(long *)(*pauVar13 + 8) = __s_00[7];
      __s_00[7] = (long)pauVar13;
      goto LAB_004b6351;
    }
    pcVar15 = *(char **)(param_1 + 0x38);
    iVar5 = (*(code *)PTR_fstat64_004db280)(*(undefined4 *)(param_1 + 0x18));
    uVar8 = 0x70a;
    if (iVar5 == 0) {
      sVar21 = strlen(pcVar15);
      iVar5 = sqlite3_initialize();
      if (iVar5 == 0) {
        iVar5 = (int)sVar21 + 6;
        sVar21 = (long)iVar5 + 0x60;
        __s_00 = (long *)sqlite3Malloc(sVar21);
        if (__s_00 != (long *)0x0) {
          memset(__s_00,0,sVar21);
          plVar1 = __s_00 + 0xc;
          __s_00[2] = (long)plVar1;
          sqlite3_snprintf(iVar5,plVar1,"%s-shm",pcVar15);
          lVar3 = *(long *)(param_1 + 0x10);
          *(undefined4 *)(__s_00 + 3) = 0xffffffff;
          *(long **)(lVar3 + 0x38) = __s_00;
          *__s_00 = lVar3;
          if (DAT_004d9164 != '\0') {
            __s_00[1] = 8;
          }
          if (*(char *)(lVar20 + 0x21) != '\0') goto LAB_004b66f1;
          lVar20 = sqlite3_uri_parameter(*(undefined8 *)(param_1 + 0x38),"readonly_shm");
          if ((lVar20 == 0) || (cVar4 = getSafetyLevel(lVar20,1,0), cVar4 == '\0')) {
            iVar5 = robust_open(plVar1,0x20042,local_c0 & 0x1ff);
            *(int *)(__s_00 + 3) = iVar5;
            if (iVar5 < 0) goto LAB_004b68ff;
          }
          else {
LAB_004b68ff:
            iVar5 = robust_open(plVar1,0x20000,local_c0 & 0x1ff);
            *(int *)(__s_00 + 3) = iVar5;
            if (iVar5 < 0) {
              sqlite3_log(0xe,"%s at line %d of [%.10s]","cannot open file",0x97f3,
                          "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
              piVar9 = __errno_location();
              iVar5 = *piVar9;
              pcVar15 = strerror(iVar5);
              sqlite3_log(0xe,"os_unix.c:%d: (%d) %s(%s) - %s",0x97f3,iVar5,&DAT_004b7cab,plVar1,
                          pcVar15,param_6);
              uVar8 = 0xe;
              goto LAB_004b69aa;
            }
            *(undefined1 *)((long)__s_00 + 0x22) = 1;
          }
          iVar7 = (*(code *)PTR_geteuid_004db400)();
          if (iVar7 == 0) {
            (*(code *)PTR_fchown_004db3e8)(iVar5,local_bc,local_b8);
          }
          uVar8 = unixLockSharedMemory(param_1,__s_00);
          if ((uVar8 == 0) || (uVar8 == 0x508)) {
            lVar20 = __s_00[7];
            *(long **)*pauVar13 = __s_00;
            *(int *)(__s_00 + 6) = (int)__s_00[6] + 1;
            *(undefined1 (**) [16])(param_1 + 0x40) = pauVar13;
            *(long *)(*pauVar13 + 8) = lVar20;
            __s_00[7] = (long)pauVar13;
            if (uVar8 != 0) {
              uVar11 = 0x508;
              goto LAB_004b6398;
            }
            goto LAB_004b6351;
          }
          goto LAB_004b69aa;
        }
      }
      uVar8 = 7;
    }
LAB_004b69aa:
    unixShmPurge(param_1);
    sqlite3_free(pauVar13);
    uVar11 = (ulong)uVar8;
    goto LAB_004b6398;
  }
  __s_00 = (long *)**(undefined8 **)(param_1 + 0x40);
LAB_004b6351:
  if (*(char *)((long)__s_00 + 0x23) == '\0') {
LAB_004b635c:
    uVar19 = (param_2 + iVar16) - (param_2 + iVar16) % iVar16;
    uVar8 = (uint)*(ushort *)(__s_00 + 4);
    if ((int)uVar8 < (int)uVar19) {
      *(int *)((long)__s_00 + 0x1c) = param_3;
      if (-1 < (int)__s_00[3]) {
        iVar5 = (*(code *)PTR_fstat64_004db280)((int)__s_00[3],local_d8);
        if (iVar5 != 0) {
          uVar2 = *(ushort *)(__s_00 + 4);
joined_r0x004b674d:
          if ((int)(uint)uVar2 <= param_2) {
            *param_5 = 0;
            uVar11 = 0x130a;
            goto LAB_004b6398;
          }
          uVar11 = 0x130a;
          goto LAB_004b6502;
        }
        iVar5 = uVar19 * param_3;
        if (local_a8 < iVar5) {
          if (param_4 == 0) {
            uVar8 = (uint)*(ushort *)(__s_00 + 4);
            goto joined_r0x004b6603;
          }
          lVar20 = local_a8 + 0xfff;
          if (-1 < local_a8) {
            lVar20 = local_a8;
          }
          iVar7 = iVar5 + 0xfff;
          if (-1 < iVar5) {
            iVar7 = iVar5;
          }
          iVar5 = (int)(lVar20 >> 0xc);
          if (iVar5 < iVar7 >> 0xc) {
            lVar20 = (long)iVar5 * 0x1000 + 0xfff;
            do {
              iVar6 = seekAndWriteFd((int)__s_00[3],lVar20,"",1,local_dc);
              if (iVar6 != 1) {
                piVar9 = __errno_location();
                pcVar15 = (char *)__s_00[2];
                iVar5 = *piVar9;
                pcVar10 = strerror(iVar5);
                if (pcVar15 == (char *)0x0) {
                  pcVar15 = "";
                }
                sqlite3_log(0x130a,"os_unix.c:%d: (%d) %s(%s) - %s",0x9883,iVar5,"write",pcVar15,
                            pcVar10);
                uVar2 = *(ushort *)(__s_00 + 4);
                goto joined_r0x004b674d;
              }
              lVar20 = lVar20 + 0x1000;
            } while (((ulong)(uint)((iVar7 >> 0xc) - iVar5) + (long)iVar5) * 0x1000 + 0xfff !=
                     lVar20);
          }
        }
      }
      lVar20 = __s_00[5];
      iVar5 = sqlite3_initialize();
      if ((iVar5 != 0) || (lVar20 = sqlite3Realloc(lVar20), lVar20 == 0)) {
        if ((int)(uint)*(ushort *)(__s_00 + 4) <= param_2) {
          *param_5 = 0;
          uVar11 = 0xc0a;
          goto LAB_004b6398;
        }
        uVar11 = 0xc0a;
        goto LAB_004b6502;
      }
      uVar2 = *(ushort *)(__s_00 + 4);
      uVar8 = (uint)uVar2;
      __s_00[5] = lVar20;
      uVar17 = (uint)uVar2;
      if (uVar19 != uVar2 && (int)uVar17 <= (int)uVar19) {
        sVar21 = (size_t)(param_3 * iVar16);
        do {
          if ((int)__s_00[3] < 0) {
            iVar5 = sqlite3_initialize();
            if ((iVar5 != 0) || (__s = (void *)sqlite3Malloc(sVar21), __s == (void *)0x0)) {
              if ((int)(uint)*(ushort *)(__s_00 + 4) <= param_2) {
                *param_5 = 0;
                goto LAB_004b66ac;
              }
              uVar11 = 7;
              *param_5 = *(undefined8 *)(__s_00[5] + lVar18 * 8);
              goto LAB_004b6398;
            }
            puVar12 = memset(__s,0,sVar21);
          }
          else {
            puVar12 = (undefined1 *)
                      (*(code *)PTR_mmap64_004db418)
                                (0,sVar21,(-(*(char *)((long)__s_00 + 0x22) == '\0') & 2U) + 1,1,
                                 (int)__s_00[3],((ulong)uVar17 & 0xffff) * (long)param_3);
            if (puVar12 == &DAT_ffffffffffffffff) {
              piVar9 = __errno_location();
              pcVar15 = (char *)__s_00[2];
              iVar5 = *piVar9;
              pcVar10 = strerror(iVar5);
              if (pcVar15 == (char *)0x0) {
                pcVar15 = "";
              }
              sqlite3_log(0x150a,"os_unix.c:%d: (%d) %s(%s) - %s",0x989e,iVar5,&DAT_004b72dc,pcVar15
                          ,pcVar10);
              if (param_2 < (int)(uint)*(ushort *)(__s_00 + 4)) {
                uVar11 = 0x150a;
                goto LAB_004b6502;
              }
              *param_5 = 0;
              uVar11 = 0x150a;
              goto LAB_004b6398;
            }
          }
          uVar2 = *(ushort *)(__s_00 + 4);
          lVar20 = __s_00[5];
          puVar14 = (undefined8 *)(lVar20 + (ulong)uVar2 * 8);
          do {
            *puVar14 = puVar12;
            puVar14 = puVar14 + 1;
            puVar12 = puVar12 + param_3;
          } while ((undefined8 *)(lVar20 + ((long)iVar16 + (ulong)uVar2) * 8) != puVar14);
          uVar17 = (uint)uVar2 + iVar16;
          uVar8 = uVar17 & 0xffff;
          *(short *)(__s_00 + 4) = (short)uVar17;
        } while ((int)uVar8 < (int)uVar19);
      }
    }
joined_r0x004b6603:
    if (param_2 < (int)uVar8) {
      *param_5 = *(undefined8 *)(__s_00[5] + lVar18 * 8);
      uVar11 = (ulong)(*(char *)((long)__s_00 + 0x22) != '\0') << 3;
    }
    else {
      cVar4 = *(char *)((long)__s_00 + 0x22);
      *param_5 = 0;
      uVar11 = (ulong)(cVar4 != '\0') << 3;
    }
  }
  else {
    uVar11 = unixLockSharedMemory(param_1,__s_00);
    if ((int)uVar11 == 0) {
      *(undefined1 *)((long)__s_00 + 0x23) = 0;
      goto LAB_004b635c;
    }
    if ((int)(uint)*(ushort *)(__s_00 + 4) <= param_2) {
      *param_5 = 0;
      goto LAB_004b6398;
    }
LAB_004b6502:
    *param_5 = *(undefined8 *)(__s_00[5] + lVar18 * 8);
  }
LAB_004b6398:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar11;
}

