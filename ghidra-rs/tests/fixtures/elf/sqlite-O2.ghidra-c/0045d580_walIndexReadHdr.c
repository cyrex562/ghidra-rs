
int walIndexReadHdr(long param_1,undefined4 *param_2)

{
  undefined8 *puVar1;
  char cVar2;
  uint uVar3;
  void *pvVar4;
  int iVar5;
  int iVar6;
  uint uVar7;
  uint uVar8;
  int iVar9;
  uint uVar10;
  long lVar11;
  void *__src;
  ulong uVar12;
  long lVar13;
  ulong uVar14;
  uint uVar15;
  int iVar16;
  int iVar17;
  uint uVar18;
  char cVar19;
  long in_FS_OFFSET;
  undefined8 local_c0;
  uint local_a0;
  undefined4 local_88;
  int local_84;
  long local_80;
  long local_78;
  void *local_70;
  uint local_68;
  int local_64;
  uint local_60;
  uint local_5c;
  undefined8 local_58;
  uint local_50;
  uint local_4c;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if ((*(int *)(param_1 + 0x28) < 1) || (local_80 = **(long **)(param_1 + 0x30), local_80 == 0)) {
    iVar6 = walIndexPageRealloc(param_1,0,&local_80);
    if (iVar6 == 0) {
      if (local_80 != 0) goto LAB_0045d5ca;
      goto LAB_0045d5e4;
    }
    if (iVar6 != 0x508) goto LAB_0045d683;
    *(undefined1 *)(param_1 + 0x46) = 1;
    *(undefined1 *)(param_1 + 0x3f) = 2;
    *param_2 = 1;
    if (local_80 != 0) goto LAB_0045d5cd;
    cVar19 = *(char *)(param_1 + 0x40);
LAB_0045d6f2:
    *(undefined1 *)(param_1 + 0x40) = 1;
    if (((*(int *)(param_1 + 0x28) < 1) || (**(long **)(param_1 + 0x30) == 0)) &&
       (iVar6 = walIndexPageRealloc(param_1,0,&local_80), iVar6 != 0)) {
LAB_0045d81a:
      if ((cVar19 != '\0') ||
         (*(undefined1 *)(param_1 + 0x40) = 0, *(char *)(param_1 + 0x3f) != '\0'))
      goto LAB_0045d62e;
LAB_0045d831:
      (**(code **)(**(long **)(param_1 + 8) + 0x70))(*(long **)(param_1 + 8),0,1,9);
LAB_0045d671:
      if (*(char *)(param_1 + 0x46) == '\0') goto LAB_0045d683;
      if (iVar6 != 0) goto LAB_0045d634;
    }
    else {
      iVar5 = walIndexTryHdr(param_1,param_2);
      if (iVar5 != 0) {
        iVar16 = *(byte *)(param_1 + 0x41) + 1;
        if ((*(char *)(param_1 + 0x3f) == '\0') &&
           (iVar6 = (**(code **)(**(long **)(param_1 + 8) + 0x70))
                              (*(long **)(param_1 + 8),iVar16,3 - iVar16,10), iVar6 != 0)) {
          *param_2 = 1;
          goto LAB_0045d81a;
        }
        *(undefined1 (*) [16])(param_1 + 0x48) = (undefined1  [16])0x0;
        *(undefined1 (*) [16])(param_1 + 0x58) = (undefined1  [16])0x0;
        *(undefined1 (*) [16])(param_1 + 0x68) = (undefined1  [16])0x0;
        iVar6 = (**(code **)(**(long **)(param_1 + 0x10) + 0x30))
                          (*(long **)(param_1 + 0x10),&local_78);
        if (iVar6 != 0) goto LAB_0045dcc0;
        if (local_78 < 0x21) goto LAB_0045d8f2;
        iVar6 = (**(code **)(**(long **)(param_1 + 0x10) + 0x10))
                          (*(long **)(param_1 + 0x10),&local_68,0x20,0);
        if (iVar6 != 0) goto LAB_0045dcc0;
        if ((local_68 & 0xfeffffff) == 0x82067f37) {
          uVar3 = local_60 >> 0x18 | (local_60 & 0xff0000) >> 8;
          uVar18 = uVar3 | (local_60 & 0xff00) << 8 | local_60 << 0x18;
          if (((uVar18 - 1 & uVar18) != 0) || (0xfe00 < uVar18 - 0x200)) goto LAB_0045d8f2;
          *(uint *)(param_1 + 0x38) = uVar18;
          uVar10 = local_68 >> 0x18 & 1;
          *(uint *)(param_1 + 0x88) =
               local_5c >> 0x18 | (local_5c & 0xff0000) >> 8 | (local_5c & 0xff00) << 8 |
               local_5c << 0x18;
          *(char *)(param_1 + 0x55) = (char)uVar10;
          *(undefined8 *)(param_1 + 0x68) = local_58;
          walChecksumBytes(uVar10 ^ 1,&local_68,0x18,0);
          if ((*(uint *)(param_1 + 0x60) !=
               (local_50 >> 0x18 | (local_50 & 0xff0000) >> 8 | (local_50 & 0xff00) << 8 |
               local_50 << 0x18)) ||
             (*(uint *)(param_1 + 100) !=
              (local_4c >> 0x18 | (local_4c & 0xff0000) >> 8 | (local_4c & 0xff00) << 8 |
              local_4c << 0x18))) goto LAB_0045d8f2;
          if (local_64 == 0x18e22d00) {
            iVar6 = sqlite3_initialize();
            if ((iVar6 != 0) || (lVar11 = sqlite3Malloc((long)(int)(uVar18 + 0x8018)), lVar11 == 0))
            {
              iVar6 = 7;
              goto LAB_0045dcc0;
            }
            iVar17 = uVar18 + 0x18;
            __src = (void *)((ulong)uVar18 + lVar11 + 0x18);
            local_c0 = 0;
            uVar12 = (local_78 + -0x20) / (long)iVar17;
            uVar10 = 0;
            uVar7 = (uint)uVar12;
            do {
              uVar15 = 1;
              if (uVar10 != 0) {
                uVar15 = uVar10 * 0x1000 - 0x21;
              }
              if (((int)uVar10 < *(int *)(param_1 + 0x28)) &&
                 (local_70 = *(void **)(*(long *)(param_1 + 0x30) + (long)(int)uVar10 * 8),
                 local_70 != (void *)0x0)) {
                iVar6 = 0;
              }
              else {
                iVar6 = walIndexPageRealloc(param_1,uVar10,&local_70);
              }
              pvVar4 = local_70;
              if (local_70 == (void *)0x0) break;
              uVar14 = (ulong)(uVar10 * 0x1000) + 0xfde;
              uVar8 = uVar7;
              if (uVar14 <= (uVar12 & 0xffffffff)) {
                uVar8 = (uint)uVar14;
              }
              uVar14 = (ulong)uVar10;
              puVar1 = (undefined8 *)(*(long *)(param_1 + 0x30) + uVar14 * 8);
              if (uVar8 < uVar15) {
                *puVar1 = local_70;
                if (uVar10 == 0) goto LAB_0045df12;
                memcpy(local_70,__src,0x8000);
              }
              else {
                *puVar1 = __src;
                do {
                  iVar6 = (**(code **)(**(long **)(param_1 + 0x10) + 0x10))
                                    (*(long **)(param_1 + 0x10),lVar11,iVar17,
                                     (ulong)(uVar15 - 1) * (long)iVar17 + 0x20);
                  if (iVar6 != 0) {
LAB_0045dc1f:
                    *(void **)(*(long *)(param_1 + 0x30) + uVar14 * 8) = pvVar4;
                    lVar13 = 0x88;
                    if (uVar10 == 0) goto LAB_0045dc42;
                    goto LAB_0045dc40;
                  }
                  iVar9 = walDecodeFrame(param_1,&local_88,&local_84,lVar11 + 0x18);
                  iVar6 = 0;
                  if ((iVar9 == 0) || (iVar6 = walIndexAppend(param_1,uVar15,local_88), iVar6 != 0))
                  goto LAB_0045dc1f;
                  if (local_84 != 0) {
                    *(ushort *)(param_1 + 0x56) = (ushort)uVar3 & 0xff00 | (ushort)(uVar18 >> 0x10);
                    local_c0 = *(undefined8 *)(param_1 + 0x60);
                    *(ulong *)(param_1 + 0x58) = CONCAT44(local_84,uVar15);
                  }
                  uVar15 = uVar15 + 1;
                } while (uVar15 <= uVar8);
                iVar6 = 0;
                *(void **)(*(long *)(param_1 + 0x30) + uVar14 * 8) = pvVar4;
                if (uVar10 == 0) {
LAB_0045df12:
                  memcpy((void *)((long)pvVar4 + 0x88),(void *)((long)__src + 0x88),0x7f78);
                }
                else {
LAB_0045dc40:
                  lVar13 = 0;
LAB_0045dc42:
                  memcpy((void *)((long)pvVar4 + lVar13),(void *)((long)__src + lVar13),
                         0x8000 - lVar13);
                  if (uVar15 <= uVar8) break;
                }
              }
              uVar10 = uVar10 + 1;
              local_a0 = (uint)((ulong)(uVar7 + 0x1000) - 0xfdf >> 0xc);
            } while (uVar10 <= local_a0);
            sqlite3_free(lVar11);
            if (iVar6 != 0) goto LAB_0045dcc0;
            goto LAB_0045d8f6;
          }
          sqlite3_log(0xe,"%s at line %d of [%.10s]","cannot open file",0xf0ed,
                      "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
          iVar6 = 0xe;
        }
        else {
LAB_0045d8f2:
          local_c0 = 0;
LAB_0045d8f6:
          *(undefined8 *)(param_1 + 0x60) = local_c0;
          walIndexWriteHdr(param_1);
          iVar17 = 4;
          lVar11 = **(long **)(param_1 + 0x30);
          iVar6 = *(int *)(param_1 + 0x58);
          *(undefined4 *)(lVar11 + 0x60) = 0;
          *(int *)(lVar11 + 0x80) = iVar6;
          *(undefined4 *)(lVar11 + 100) = 0;
          if (*(char *)(param_1 + 0x3f) != '\0') {
            if (iVar6 == 0) {
              *(undefined4 *)(lVar11 + 0x68) = 0xffffffff;
            }
            else {
              *(int *)(lVar11 + 0x68) = iVar6;
            }
LAB_0045de90:
            iVar5 = 2;
            goto LAB_0045d9b5;
          }
          while (iVar6 = (**(code **)(**(long **)(param_1 + 8) + 0x70))
                                   (*(long **)(param_1 + 8),iVar17,1,10), iVar6 == 0) {
            cVar2 = *(char *)(param_1 + 0x3f);
            if (iVar5 == 1) {
              if (*(int *)(param_1 + 0x58) == 0) {
                *(undefined4 *)(lVar11 + 0x68) = 0xffffffff;
              }
              else {
                *(int *)(lVar11 + 0x68) = *(int *)(param_1 + 0x58);
              }
              if (cVar2 != '\0') goto LAB_0045de90;
LAB_0045d988:
              (**(code **)(**(long **)(param_1 + 8) + 0x70))(*(long **)(param_1 + 8),iVar17,1,9);
            }
            else {
              *(undefined4 *)(lVar11 + 100 + (long)iVar5 * 4) = 0xffffffff;
              if (cVar2 == '\0') goto LAB_0045d988;
            }
            while( true ) {
              iVar6 = 0;
LAB_0045d9a7:
              iVar5 = iVar5 + 1;
              if (iVar5 == 5) {
                if (*(int *)(param_1 + 0x5c) != 0) {
                  sqlite3_log(0x11b,"recovered %d frames from WAL file %s",
                              *(undefined4 *)(param_1 + 0x58),*(undefined8 *)(param_1 + 0x80));
                }
                goto LAB_0045dcc0;
              }
LAB_0045d9b5:
              iVar17 = iVar5 + 3;
              if (*(char *)(param_1 + 0x3f) == '\0') break;
              *(undefined4 *)(lVar11 + 100 + (long)iVar5 * 4) = 0xffffffff;
            }
          }
          if (iVar6 == 5) goto LAB_0045d9a7;
        }
LAB_0045dcc0:
        if (*(char *)(param_1 + 0x3f) == '\0') {
          (**(code **)(**(long **)(param_1 + 8) + 0x70))
                    (*(long **)(param_1 + 8),iVar16,3 - iVar16,9);
        }
        *param_2 = 1;
        if ((cVar19 != '\0') ||
           (*(undefined1 *)(param_1 + 0x40) = 0, *(char *)(param_1 + 0x3f) != '\0'))
        goto LAB_0045d671;
        goto LAB_0045d831;
      }
      if ((cVar19 == '\0') &&
         (*(undefined1 *)(param_1 + 0x40) = 0, *(char *)(param_1 + 0x3f) == '\0')) {
        (**(code **)(**(long **)(param_1 + 8) + 0x70))(*(long **)(param_1 + 8),0,1,9);
      }
      if (*(int *)(param_1 + 0x48) != 0x2de218) goto LAB_0045d73b;
      iVar6 = 0;
      if (*(char *)(param_1 + 0x46) == '\0') goto LAB_0045d683;
    }
    iVar6 = 0;
  }
  else {
LAB_0045d5ca:
    iVar6 = 0;
LAB_0045d5cd:
    iVar5 = walIndexTryHdr(param_1,param_2);
    if (iVar5 == 0) {
      if (*(int *)(param_1 + 0x48) == 0x2de218) goto LAB_0045d671;
LAB_0045d73b:
      sqlite3_log(0xe,"%s at line %d of [%.10s]","cannot open file",0xf578,
                  "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
      iVar6 = 0xe;
      if (*(char *)(param_1 + 0x46) == '\0') goto LAB_0045d683;
      walIndexClose(param_1,0);
      *(undefined1 *)(param_1 + 0x46) = 0;
      iVar6 = 0xe;
    }
    else {
LAB_0045d5e4:
      if ((*(char *)(param_1 + 0x46) == '\0') && ((*(byte *)(param_1 + 0x42) & 2) != 0)) {
        if (*(char *)(param_1 + 0x3f) == '\0') {
          iVar6 = (**(code **)(**(long **)(param_1 + 8) + 0x70))(*(long **)(param_1 + 8),0,1,6);
          if (iVar6 != 0) goto LAB_0045d62e;
          if (*(char *)(param_1 + 0x3f) == '\0') {
            (**(code **)(**(long **)(param_1 + 8) + 0x70))(*(long **)(param_1 + 8),0,1,5);
          }
          if (*(char *)(param_1 + 0x46) != '\0') {
            walIndexClose(param_1,0);
            *(undefined1 *)(param_1 + 0x46) = 0;
            iVar6 = 0x108;
            goto LAB_0045d67f;
          }
        }
        iVar6 = 0x108;
        goto LAB_0045d683;
      }
      cVar19 = *(char *)(param_1 + 0x40);
      if (((cVar19 != '\0') || (*(char *)(param_1 + 0x3f) != '\0')) ||
         (iVar6 = (**(code **)(**(long **)(param_1 + 8) + 0x70))(*(long **)(param_1 + 8),0,1,10),
         iVar6 == 0)) goto LAB_0045d6f2;
LAB_0045d62e:
      if (*(char *)(param_1 + 0x46) == '\0') goto LAB_0045d683;
LAB_0045d634:
      walIndexClose(param_1,0);
      *(undefined1 *)(param_1 + 0x46) = 0;
      if (iVar6 == 0x20a) {
        iVar6 = -1;
      }
    }
  }
LAB_0045d67f:
  *(undefined1 *)(param_1 + 0x3f) = 0;
LAB_0045d683:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar6;
}

