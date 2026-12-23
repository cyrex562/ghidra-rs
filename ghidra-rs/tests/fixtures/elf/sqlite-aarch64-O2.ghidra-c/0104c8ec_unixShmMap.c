
ulong unixShmMap(long param_1,int param_2,uint param_3,int param_4,undefined8 *param_5)

{
  char *pcVar1;
  ushort uVar2;
  uint uVar3;
  char cVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  undefined8 *puVar10;
  __off64_t _Var11;
  int *piVar12;
  ____u8 puVar13;
  char *pcVar14;
  uint uVar15;
  undefined8 uVar16;
  uint uVar17;
  undefined4 uVar18;
  long lVar19;
  usize uVar20;
  long *plVar21;
  ulong uVar22;
  long lVar23;
  ____u8 puVar24;
  ____u8 dest;
  char *pcVar25;
  c_char *s;
  ulong uVar26;
  undefined1 auStack_e0 [16];
  uint local_d0;
  undefined4 local_c8;
  undefined4 uStack_c4;
  long local_b0;
  
  uVar5 = (*(code *)PTR_unixGetpagesize_01118970)();
  uVar17 = uVar5;
  if ((int)uVar5 < 0x8001) {
    uVar17 = 0x8000;
  }
  if (*(undefined8 **)(param_1 + 0x40) == (undefined8 *)0x0) {
    iVar7 = sqlite3_initialize();
    if ((iVar7 != 0) || (puVar10 = (undefined8 *)sqlite3Malloc(0x18), puVar10 == (undefined8 *)0x0))
    {
      return 7;
    }
    *puVar10 = 0;
    puVar10[1] = 0;
    puVar10[2] = 0;
    lVar19 = *(long *)(param_1 + 0x10);
    dest = *(____u8 *)(lVar19 + 0x38);
    if (dest == (____u8)0x0) {
      s = *(c_char **)(param_1 + 0x38);
      iVar7 = (*(code *)PTR_fstat64_01118790)(*(undefined4 *)(param_1 + 0x18),auStack_e0);
      if (iVar7 != 0) {
        uVar26 = 0x70a;
        goto LAB_0104ccd0;
      }
      uVar20 = strlen(s);
      iVar7 = sqlite3_initialize();
      if (iVar7 == 0) {
        iVar7 = (int)uVar20;
        dest = (____u8)sqlite3Malloc((long)iVar7 + 0x66);
        if (dest != (____u8)0x0) {
          fastMemset(dest,0,(long)iVar7 + 0x66);
          *(____u8 *)(dest + 0x10) = dest + 0x60;
          sqlite3_snprintf(iVar7 + 6,dest + 0x60,"%s-shm",s);
          dest[0x18] = 0xff;
          dest[0x19] = 0xff;
          dest[0x1a] = 0xff;
          dest[0x1b] = 0xff;
          lVar23 = *(long *)(param_1 + 0x10);
          *(____u8 *)(lVar23 + 0x38) = dest;
          *(long *)dest = lVar23;
          if (DAT_0111854c != '\0') {
            dest[8] = 8;
            dest[9] = 0;
            dest[10] = 0;
            dest[0xb] = 0;
            dest[0xc] = 0;
            dest[0xd] = 0;
            dest[0xe] = 0;
            dest[0xf] = 0;
          }
          if (*(char *)(lVar19 + 0x21) != '\0') {
            uVar26 = 0;
            goto LAB_0104c9e0;
          }
          lVar19 = sqlite3_uri_parameter(*(undefined8 *)(param_1 + 0x38),"readonly_shm");
          if ((lVar19 == 0) || (cVar4 = getSafetyLevel(lVar19,1,0), cVar4 == '\0')) {
            iVar7 = robust_open(dest + 0x60,0x8042,local_d0 & 0x1ff);
            *(int *)(dest + 0x18) = iVar7;
            if (iVar7 < 0) goto LAB_0104ceac;
          }
          else {
LAB_0104ceac:
            iVar7 = robust_open(dest + 0x60,0x8000,local_d0 & 0x1ff);
            *(int *)(dest + 0x18) = iVar7;
            if (iVar7 < 0) {
              sqlite3_log(0xe,"%s at line %d of [%.10s]","cannot open file",0x97f3,&DAT_01004379);
              unixLogErrorAtLine(0xe,&DAT_01002eeb,dest + 0x60,0x97f3);
              uVar26 = 0xe;
              goto LAB_0104ccd0;
            }
            dest[0x22] = 1;
          }
          iVar9 = (*(code *)PTR_geteuid_01118910)();
          if (iVar9 == 0) {
            (*(code *)PTR_fchown_011188f8)(iVar7,local_c8,uStack_c4);
          }
          uVar26 = unixLockSharedMemory(param_1,dest);
          if (((int)uVar26 != 0x508) && ((int)uVar26 != 0)) goto LAB_0104ccd0;
          goto LAB_0104c9e0;
        }
      }
      uVar26 = 7;
LAB_0104ccd0:
      unixShmPurge(param_1);
      if (sqlite3Config != 0) {
        iVar7 = (*DAT_01118580)(puVar10);
        sqlite3Stat = sqlite3Stat - iVar7;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar10);
      return uVar26 & 0xffffffff;
    }
    uVar26 = 0;
LAB_0104c9e0:
    *puVar10 = dest;
    *(int *)(dest + 0x30) = *(int *)(dest + 0x30) + 1;
    *(undefined8 **)(param_1 + 0x40) = puVar10;
    puVar10[1] = *(undefined8 *)(dest + 0x38);
    *(undefined8 **)(dest + 0x38) = puVar10;
    if ((int)uVar26 != 0) {
      return uVar26;
    }
  }
  else {
    dest = (____u8)**(undefined8 **)(param_1 + 0x40);
  }
  if (dest[0x23] != 0) {
    uVar6 = unixLockSharedMemory(param_1,dest);
    if (uVar6 != 0) goto LAB_0104cb20;
    dest[0x23] = 0;
  }
  uVar6 = uVar17 >> 0xf;
  uVar26 = (ulong)uVar6;
  iVar7 = 0;
  if (uVar6 != 0) {
    iVar7 = (int)(uVar6 + param_2) / (int)uVar6;
  }
  uVar3 = iVar7 * uVar6;
  if ((int)(uint)*(ushort *)(dest + 0x20) < (int)uVar3) {
    *(uint *)(dest + 0x1c) = param_3;
    if (-1 < *(int *)(dest + 0x18)) {
      iVar7 = (*(code *)PTR_fstat64_01118790)(*(int *)(dest + 0x18),auStack_e0);
      if (iVar7 != 0) {
        uVar6 = 0x130a;
        goto LAB_0104cb20;
      }
      iVar7 = uVar3 * param_3;
      if (local_b0 < iVar7) {
        if (param_4 == 0) goto LAB_0104cb1c;
        lVar19 = local_b0 + 0xfff;
        if (-1 < local_b0) {
          lVar19 = local_b0;
        }
        iVar9 = iVar7 + 0xfff;
        if (-1 < iVar7) {
          iVar9 = iVar7;
        }
        iVar7 = (int)(lVar19 >> 0xc);
        if (iVar7 < iVar9 >> 0xc) {
          lVar19 = (long)iVar7;
          do {
            iVar7 = *(int *)(dest + 0x18);
            while( true ) {
              _Var11 = lseek64(iVar7,lVar19 << 0xc | 0xfff,0);
              if (_Var11 < 0) goto LAB_0104cd30;
              iVar8 = (*(code *)PTR_write_01118820)(iVar7,"",1);
              if (-1 < iVar8) break;
              piVar12 = __errno_location();
              if (*piVar12 != 4) goto LAB_0104cd30;
            }
            if (iVar8 != 1) {
LAB_0104cd30:
              pcVar25 = *(char **)(dest + 0x10);
              piVar12 = __errno_location();
              iVar7 = *piVar12;
              pcVar14 = strerror(iVar7);
              pcVar1 = "";
              if (pcVar25 != (char *)0x0) {
                pcVar1 = pcVar25;
              }
              sqlite3_log(0x130a,"os_unix.c:%d: (%d) %s(%s) - %s",0x9883,iVar7,"write",pcVar1,
                          pcVar14);
              uVar6 = 0x130a;
              goto LAB_0104cb20;
            }
            lVar19 = lVar19 + 1;
          } while (lVar19 != iVar9 >> 0xc);
        }
      }
    }
    uVar16 = *(undefined8 *)(dest + 0x28);
    iVar7 = sqlite3_initialize();
    if ((iVar7 != 0) ||
       (lVar19 = sqlite3Realloc(uVar16,uVar3 * 8 & ((int)(uVar3 * 8) >> 0x1f ^ 0xffffffffU)),
       lVar19 == 0)) {
      uVar6 = 0xc0a;
      goto LAB_0104cb20;
    }
    uVar15 = (uint)*(ushort *)(dest + 0x20);
    *(long *)(dest + 0x28) = lVar19;
    if ((int)(uint)*(ushort *)(dest + 0x20) < (int)uVar3) {
      uVar20 = (usize)(int)(uVar6 * param_3);
      do {
        if (*(int *)(dest + 0x18) < 0) {
          iVar7 = sqlite3_initialize();
          if ((iVar7 != 0) || (puVar13 = (____u8)sqlite3Malloc(uVar20), puVar13 == (____u8)0x0)) {
            uVar6 = 7;
            break;
          }
          fastMemset(puVar13,0,uVar20);
        }
        else {
          uVar18 = 3;
          if (dest[0x22] != 0) {
            uVar18 = 1;
          }
          puVar13 = (____u8)(*(code *)PTR_mmap64_01118928)
                                      (0,uVar20,uVar18,1,*(int *)(dest + 0x18),
                                       (long)(int)(uVar15 & 0xffff) * (long)(int)param_3);
          if (puVar13 == (____u8)0xffffffffffffffff) {
            pcVar25 = *(char **)(dest + 0x10);
            piVar12 = __errno_location();
            iVar7 = *piVar12;
            pcVar14 = strerror(iVar7);
            pcVar1 = "";
            if (pcVar25 != (char *)0x0) {
              pcVar1 = pcVar25;
            }
            sqlite3_log(0x150a,"os_unix.c:%d: (%d) %s(%s) - %s",0x989e,iVar7,&DAT_01002a25,pcVar1,
                        pcVar14);
            uVar6 = 0x150a;
            break;
          }
        }
        lVar19 = *(long *)(dest + 0x28);
        uVar2 = *(ushort *)(dest + 0x20);
        if ((int)uVar5 < 0x10000) {
          uVar22 = 0;
LAB_0104cc68:
          puVar13 = puVar13 + (long)(int)param_3 * (long)(int)uVar22;
          lVar23 = uVar26 - uVar22;
          puVar10 = (undefined8 *)(lVar19 + uVar22 * 8 + (ulong)uVar2 * 8);
          do {
            lVar23 = lVar23 + -1;
            *puVar10 = puVar13;
            puVar13 = puVar13 + (int)param_3;
            puVar10 = puVar10 + 1;
          } while (lVar23 != 0);
        }
        else {
          uVar22 = uVar26 & 0xfffe;
          plVar21 = (long *)(lVar19 + (ulong)uVar2 * 8 + 8);
          puVar24 = puVar13;
          do {
            uVar22 = uVar22 - 2;
            plVar21[-1] = (long)puVar24;
            *plVar21 = (long)(puVar24 + (int)param_3);
            puVar24 = puVar24 + (-(ulong)(param_3 >> 0x1f) & 0xfffffffe00000000 |
                                (ulong)param_3 << 1);
            plVar21 = plVar21 + 2;
          } while (uVar22 != 0);
          uVar22 = uVar26 & 0xfffe;
          if ((uVar26 & 0xfffe) != uVar26) goto LAB_0104cc68;
        }
        uVar15 = (uint)uVar2 + (uVar17 >> 0xf);
        uVar6 = 0;
        *(short *)(dest + 0x20) = (short)uVar15;
      } while ((uVar15 & 0xffff) < uVar3);
      goto LAB_0104cb20;
    }
  }
LAB_0104cb1c:
  uVar6 = 0;
LAB_0104cb20:
  if (param_2 < (int)(uint)*(ushort *)(dest + 0x20)) {
    uVar16 = *(undefined8 *)(*(long *)(dest + 0x28) + (long)param_2 * 8);
  }
  else {
    uVar16 = 0;
  }
  *param_5 = uVar16;
  uVar17 = 8;
  if (dest[0x22] == 0 || uVar6 != 0) {
    uVar17 = uVar6;
  }
  return (ulong)uVar17;
}

