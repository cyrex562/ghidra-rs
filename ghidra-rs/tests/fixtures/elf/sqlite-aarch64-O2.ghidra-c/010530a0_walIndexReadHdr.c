
int walIndexReadHdr(long param_1,undefined4 *param_2)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  long lVar4;
  ulong uVar5;
  ulong uVar6;
  char cVar7;
  byte bVar8;
  ulong uVar9;
  uint uVar10;
  bool bVar11;
  int iVar12;
  int iVar13;
  ulong uVar14;
  long lVar15;
  ulong uVar16;
  uint uVar17;
  long lVar18;
  undefined8 *puVar19;
  long lVar20;
  uint uVar21;
  undefined8 *puVar22;
  ulong uVar23;
  int iVar24;
  int iVar25;
  undefined8 uVar26;
  undefined8 uVar27;
  undefined8 uVar28;
  undefined8 uVar29;
  undefined8 uVar30;
  long local_d0;
  long local_a0;
  int local_98;
  undefined4 local_94;
  long local_90;
  byte local_88;
  byte local_87;
  byte local_86;
  byte local_85;
  uint local_84;
  byte local_80;
  byte local_7f;
  byte local_7e;
  undefined1 local_7d;
  uint local_7c;
  undefined8 local_78;
  uint local_70;
  uint local_6c;
  long local_68;
  
  if ((0 < *(int *)(param_1 + 0x28)) && (local_a0 = **(long **)(param_1 + 0x30), local_a0 != 0)) {
    iVar13 = 0;
LAB_01053128:
    iVar12 = walIndexTryHdr(param_1,param_2);
    if (iVar12 != 0) goto LAB_01053138;
    goto LAB_010532a0;
  }
  iVar13 = walIndexPageRealloc(param_1,0,&local_a0);
  if (iVar13 != 0) {
    if (iVar13 != 0x508) {
      return iVar13;
    }
    *(undefined1 *)(param_1 + 0x46) = 1;
    *(undefined1 *)(param_1 + 0x3f) = 2;
    *param_2 = 1;
  }
  if (local_a0 != 0) goto LAB_01053128;
LAB_01053138:
  if ((*(char *)(param_1 + 0x46) == '\0') && ((*(byte *)(param_1 + 0x42) >> 1 & 1) != 0)) {
    if (*(char *)(param_1 + 0x3f) == '\0') {
      iVar13 = (**(code **)(**(long **)(param_1 + 8) + 0x70))(*(long **)(param_1 + 8),0,1,6);
      if (iVar13 == 0) {
        if (*(char *)(param_1 + 0x3f) != '\0') goto LAB_01053220;
        (**(code **)(**(long **)(param_1 + 8) + 0x70))(*(long **)(param_1 + 8),0,1,5);
        iVar13 = 0x108;
      }
    }
    else {
LAB_01053220:
      iVar13 = 0x108;
    }
LAB_01053464:
    if (*(char *)(param_1 + 0x46) == '\0') {
      return iVar13;
    }
    if (iVar13 == 0) goto LAB_01053528;
  }
  else {
    cVar7 = *(char *)(param_1 + 0x40);
    if (((cVar7 == '\0') && (*(char *)(param_1 + 0x3f) == '\0')) &&
       (iVar13 = (**(code **)(**(long **)(param_1 + 8) + 0x70))(*(long **)(param_1 + 8),0,1,10),
       iVar13 != 0)) goto LAB_01053464;
    *(undefined1 *)(param_1 + 0x40) = 1;
    if (((*(int *)(param_1 + 0x28) < 1) || (local_a0 = **(long **)(param_1 + 0x30), local_a0 == 0))
       && (iVar13 = walIndexPageRealloc(param_1,0,&local_a0), iVar13 != 0)) {
      bVar11 = false;
    }
    else {
      iVar13 = walIndexTryHdr(param_1,param_2);
      if (iVar13 == 0) {
        iVar13 = 0;
        bVar11 = true;
      }
      else {
        bVar8 = *(byte *)(param_1 + 0x41);
        iVar12 = 2 - (uint)bVar8;
        if ((*(char *)(param_1 + 0x3f) != '\0') ||
           (iVar13 = (**(code **)(**(long **)(param_1 + 8) + 0x70))
                               (*(long **)(param_1 + 8),bVar8 + 1,iVar12,10), iVar13 == 0)) {
          puVar22 = (undefined8 *)(param_1 + 0x48);
          *(undefined8 *)(param_1 + 0x50) = 0;
          *puVar22 = 0;
          *(undefined8 *)(param_1 + 0x60) = 0;
          *(undefined8 *)(param_1 + 0x58) = 0;
          *(undefined8 *)(param_1 + 0x70) = 0;
          *(undefined8 *)(param_1 + 0x68) = 0;
          iVar13 = (**(code **)(**(long **)(param_1 + 0x10) + 0x30))
                             (*(long **)(param_1 + 0x10),&local_68);
          if (iVar13 != 0) goto LAB_010531f0;
          if (local_68 < 0x21) goto LAB_01053550;
          iVar13 = (**(code **)(**(long **)(param_1 + 0x10) + 0x10))
                             (*(long **)(param_1 + 0x10),&local_88,0x20,0);
          if (iVar13 != 0) goto LAB_010531f0;
          if (((uint)local_88 << 0x18 | (uint)local_87 << 0x10 | (uint)local_86 << 8 |
              local_85 & 0xfe) == 0x377f0682) {
            uVar2 = (uint)local_80 * 0x1000000 | (uint)local_7f << 0x10;
            uVar3 = uVar2 | CONCAT11(local_7e,local_7d);
            if (((uVar3 & uVar3 - 1) != 0) || (uVar3 - 0x10001 < 0xffff01ff)) goto LAB_01053550;
            uVar21 = local_85 & 1;
            uVar17 = (local_7c & 0xff00ff00) >> 8 | (local_7c & 0xff00ff) << 8;
            *(uint *)(param_1 + 0x38) = uVar3;
            *(char *)(param_1 + 0x55) = (char)uVar21;
            *(uint *)(param_1 + 0x88) = uVar17 >> 0x10 | uVar17 << 0x10;
            *(undefined8 *)(param_1 + 0x68) = local_78;
            walChecksumBytes(uVar21 ^ 1,&local_88,0x18,0,param_1 + 0x60);
            uVar21 = (local_70 & 0xff00ff00) >> 8 | (local_70 & 0xff00ff) << 8;
            if ((*(uint *)(param_1 + 0x60) != (uVar21 >> 0x10 | uVar21 << 0x10)) ||
               (uVar21 = (local_6c & 0xff00ff00) >> 8 | (local_6c & 0xff00ff) << 8,
               *(uint *)(param_1 + 100) != (uVar21 >> 0x10 | uVar21 << 0x10))) goto LAB_01053550;
            uVar21 = (local_84 & 0xff00ff00) >> 8 | (local_84 & 0xff00ff) << 8;
            if ((uVar21 >> 0x10 | uVar21 << 0x10) == 0x2de218) {
              iVar13 = sqlite3_initialize();
              if (iVar13 != 0) {
                iVar13 = 7;
                goto LAB_010531f0;
              }
              uVar23 = (ulong)(uVar3 + 0x18);
              lVar20 = sqlite3Malloc(uVar23 + 0x8000);
              if (lVar20 == 0) {
                iVar13 = 7;
                goto LAB_010531f0;
              }
              uVar9 = 0;
              if (uVar23 != 0) {
                uVar9 = (local_68 + -0x20) / (long)uVar23;
              }
              uVar17 = 0;
              iVar25 = 0;
              iVar24 = 0;
              uVar21 = 0;
              uVar23 = uVar9 & 0xffffffff;
              lVar15 = lVar20 + 0x18 + (ulong)uVar3;
              uVar14 = (ulong)((uint)local_80 * 0x1000000 + (uint)local_7f * 0x10000 +
                               (uint)CONCAT11(local_7e,local_7d) + 0x18);
              do {
                uVar16 = (ulong)(uVar21 << 0xc | 0xfde);
                uVar5 = (ulong)uVar17 + 0xfde;
                if (uVar23 <= (ulong)uVar17 + 0xfde) {
                  uVar5 = uVar23;
                }
                uVar6 = uVar23;
                if (uVar16 <= uVar23) {
                  uVar6 = uVar16;
                }
                if ((int)uVar21 < *(int *)(param_1 + 0x28)) {
                  lVar18 = *(long *)(param_1 + 0x30);
                  local_d0 = *(long *)(lVar18 + (long)(int)uVar21 * 8);
                  if (local_d0 == 0) goto LAB_01053998;
                  iVar13 = 0;
                }
                else {
LAB_01053998:
                  iVar13 = walIndexPageRealloc(param_1,uVar21,&local_90);
                  local_d0 = local_90;
                  if (local_90 == 0) break;
                  lVar18 = *(long *)(param_1 + 0x30);
                }
                uVar10 = uVar21 * 0x1000 - 0x21;
                if (uVar21 == 0) {
                  uVar10 = 1;
                }
                uVar16 = (ulong)uVar10;
                *(long *)(lVar18 + (ulong)uVar21 * 8) = lVar15;
                if (uVar10 <= (uint)uVar6) {
                  lVar18 = uVar14 * (uVar16 - 1) + 0x20;
                  do {
                    iVar13 = (**(code **)(**(long **)(param_1 + 0x10) + 0x10))
                                       (*(long **)(param_1 + 0x10),lVar20,uVar3 + 0x18,lVar18);
                    if (iVar13 != 0) {
LAB_01053a8c:
                      *(long *)(*(long *)(param_1 + 0x30) + (ulong)uVar21 * 8) = local_d0;
                      lVar18 = 0x88;
                      if (uVar21 != 0) {
                        lVar18 = 0;
                      }
                      memcpyFast((____u8)(local_d0 + lVar18),(____const_u8)(lVar15 + lVar18),
                                 0x8000 - lVar18);
                      goto LAB_01053abc;
                    }
                    iVar13 = walDecodeFrame(param_1,&local_94,&local_98,lVar20 + 0x18,lVar20);
                    if (iVar13 == 0) {
                      iVar13 = 0;
                      goto LAB_01053a8c;
                    }
                    iVar13 = walIndexAppend(param_1,uVar16 & 0xffffffff,local_94);
                    if (iVar13 != 0) goto LAB_01053a8c;
                    if (local_98 != 0) {
                      iVar25 = *(int *)(param_1 + 0x60);
                      iVar24 = *(int *)(param_1 + 100);
                      *(int *)(param_1 + 0x58) = (int)uVar16;
                      *(int *)(param_1 + 0x5c) = local_98;
                      *(ushort *)(param_1 + 0x56) =
                           (ushort)local_7e * 0x100 | (ushort)(uVar2 >> 0x10);
                    }
                    uVar16 = uVar16 + 1;
                    lVar18 = lVar18 + uVar14;
                  } while (uVar5 + 1 != uVar16);
                  lVar18 = *(long *)(param_1 + 0x30);
                  iVar13 = 0;
                }
                lVar4 = 0x88;
                if (uVar21 != 0) {
                  lVar4 = 0;
                }
                *(long *)(lVar18 + (ulong)uVar21 * 8) = local_d0;
                memcpyFast((____u8)(local_d0 + lVar4),(____const_u8)(lVar15 + lVar4),0x8000 - lVar4)
                ;
                uVar21 = uVar21 + 1;
                uVar17 = uVar17 + 0x1000;
              } while (uVar21 <= (uint)((ulong)((int)uVar9 + 0x1000) + 0xffffffff021 >> 0xc));
LAB_01053abc:
              sqlite3_free(lVar20);
              if (iVar13 != 0) goto LAB_010531f0;
              goto LAB_01053558;
            }
            iVar13 = 0xe;
            sqlite3_log(0xe,"%s at line %d of [%.10s]","cannot open file",0xf0ed,&DAT_01004379);
          }
          else {
LAB_01053550:
            iVar25 = 0;
            iVar24 = 0;
LAB_01053558:
            *(int *)(param_1 + 0x60) = iVar25;
            *(int *)(param_1 + 100) = iVar24;
            *(undefined1 *)(param_1 + 0x54) = 1;
            *(undefined4 *)(param_1 + 0x48) = 0x2de218;
            uVar30 = *puVar22;
            iVar13 = *(int *)(param_1 + 0x4c) + *(int *)(param_1 + 0x50) + 0x5bc430;
            iVar1 = *(int *)(param_1 + 0x4c) + *(int *)(param_1 + 0x54) + 0x2de218 + iVar13;
            iVar13 = *(int *)(param_1 + 0x58) + iVar13 + iVar1;
            iVar1 = *(int *)(param_1 + 0x5c) + iVar1 + iVar13;
            iVar13 = iVar13 + iVar25 + iVar1;
            iVar25 = iVar1 + iVar24 + iVar13;
            iVar13 = iVar13 + *(int *)(param_1 + 0x68) + iVar25;
            puVar19 = (undefined8 *)**(long **)(param_1 + 0x30);
            *(int *)(param_1 + 0x70) = iVar13;
            *(int *)(param_1 + 0x74) = iVar25 + *(int *)(param_1 + 0x6c) + iVar13;
            uVar29 = *(undefined8 *)(param_1 + 0x60);
            uVar28 = *(undefined8 *)(param_1 + 0x58);
            uVar27 = *(undefined8 *)(param_1 + 0x70);
            uVar26 = *(undefined8 *)(param_1 + 0x68);
            puVar19[7] = *(undefined8 *)(param_1 + 0x50);
            puVar19[6] = uVar30;
            puVar19[9] = uVar29;
            puVar19[8] = uVar28;
            puVar19[0xb] = uVar27;
            puVar19[10] = uVar26;
            if (*(char *)(param_1 + 0x3f) != '\x02') {
              (**(code **)(**(long **)(param_1 + 8) + 0x78))();
            }
            uVar29 = *(undefined8 *)(param_1 + 0x60);
            uVar28 = *(undefined8 *)(param_1 + 0x58);
            uVar27 = *(undefined8 *)(param_1 + 0x70);
            uVar26 = *(undefined8 *)(param_1 + 0x68);
            uVar30 = *puVar22;
            puVar19[1] = *(undefined8 *)(param_1 + 0x50);
            *puVar19 = uVar30;
            puVar19[3] = uVar29;
            puVar19[2] = uVar28;
            puVar19[5] = uVar27;
            puVar19[4] = uVar26;
            lVar20 = **(long **)(param_1 + 0x30);
            *(undefined4 *)(lVar20 + 0x60) = 0;
            *(undefined4 *)(lVar20 + 0x80) = *(undefined4 *)(param_1 + 0x58);
            *(undefined4 *)(lVar20 + 100) = 0;
            if (*(char *)(param_1 + 0x3f) == '\0') {
              iVar13 = (**(code **)(**(long **)(param_1 + 8) + 0x70))
                                 (*(long **)(param_1 + 8),4,1,10);
              if (iVar13 != 5) {
                if (iVar13 != 0) goto LAB_010531f0;
                goto LAB_01053630;
              }
LAB_010536c4:
              if (*(char *)(param_1 + 0x3f) != '\0') goto LAB_010536cc;
              iVar13 = (**(code **)(**(long **)(param_1 + 8) + 0x70))
                                 (*(long **)(param_1 + 8),5,1,10);
              if (iVar13 != 5) {
                if (iVar13 != 0) goto LAB_010531f0;
                goto LAB_010536cc;
              }
LAB_010536f8:
              if (*(char *)(param_1 + 0x3f) != '\0') goto LAB_01053700;
              iVar13 = (**(code **)(**(long **)(param_1 + 8) + 0x70))
                                 (*(long **)(param_1 + 8),6,1,10);
              if (iVar13 != 5) {
                if (iVar13 != 0) goto LAB_010531f0;
                goto LAB_01053700;
              }
LAB_0105372c:
              if (*(char *)(param_1 + 0x3f) != '\0') goto LAB_01053734;
              iVar13 = (**(code **)(**(long **)(param_1 + 8) + 0x70))
                                 (*(long **)(param_1 + 8),7,1,10);
              if (iVar13 != 5) {
                if (iVar13 != 0) goto LAB_010531f0;
                goto LAB_01053734;
              }
            }
            else {
LAB_01053630:
              iVar13 = *(int *)(param_1 + 0x58);
              if (iVar13 == 0) {
                iVar13 = -1;
              }
              *(int *)(lVar20 + 0x68) = iVar13;
              if (*(char *)(param_1 + 0x3f) == '\0') {
                (**(code **)(**(long **)(param_1 + 8) + 0x70))(*(long **)(param_1 + 8),4,1,9);
                goto LAB_010536c4;
              }
LAB_010536cc:
              *(undefined4 *)(lVar20 + 0x6c) = 0xffffffff;
              if (*(char *)(param_1 + 0x3f) == '\0') {
                (**(code **)(**(long **)(param_1 + 8) + 0x70))(*(long **)(param_1 + 8),5,1,9);
                goto LAB_010536f8;
              }
LAB_01053700:
              *(undefined4 *)(lVar20 + 0x70) = 0xffffffff;
              if (*(char *)(param_1 + 0x3f) == '\0') {
                (**(code **)(**(long **)(param_1 + 8) + 0x70))(*(long **)(param_1 + 8),6,1,9);
                goto LAB_0105372c;
              }
LAB_01053734:
              *(undefined4 *)(lVar20 + 0x74) = 0xffffffff;
              if (*(char *)(param_1 + 0x3f) == '\0') {
                (**(code **)(**(long **)(param_1 + 8) + 0x70))(*(long **)(param_1 + 8),7,1,9);
              }
              iVar13 = 0;
            }
            if (*(int *)(param_1 + 0x5c) != 0) {
              sqlite3_log(0x11b,"recovered %d frames from WAL file %s",
                          *(undefined4 *)(param_1 + 0x58),*(undefined8 *)(param_1 + 0x80));
            }
          }
LAB_010531f0:
          if (*(char *)(param_1 + 0x3f) == '\0') {
            (**(code **)(**(long **)(param_1 + 8) + 0x70))
                      (*(long **)(param_1 + 8),bVar8 + 1,iVar12,9);
          }
        }
        bVar11 = false;
        *param_2 = 1;
      }
    }
    if ((cVar7 == '\0') && (*(undefined1 *)(param_1 + 0x40) = 0, *(char *)(param_1 + 0x3f) == '\0'))
    {
      (**(code **)(**(long **)(param_1 + 8) + 0x70))(*(long **)(param_1 + 8),0,1,9);
      if (bVar11) goto LAB_010532a0;
      goto LAB_01053464;
    }
    if (!bVar11) goto LAB_01053464;
LAB_010532a0:
    if (*(int *)(param_1 + 0x48) == 0x2de218) goto LAB_01053464;
    iVar13 = 0xe;
    sqlite3_log(0xe,"%s at line %d of [%.10s]","cannot open file",0xf578,&DAT_01004379);
    if (*(char *)(param_1 + 0x46) == '\0') {
      return 0xe;
    }
  }
  iVar12 = *(int *)(param_1 + 0x28);
  if (0 < iVar12) {
    lVar15 = *(long *)(param_1 + 0x30);
    lVar20 = 0;
    do {
      lVar18 = *(long *)(lVar15 + lVar20 * 8);
      if (lVar18 != 0) {
        if (sqlite3Config != 0) {
          iVar12 = (*DAT_01118580)(lVar18);
          sqlite3Stat = sqlite3Stat - iVar12;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(lVar18);
        lVar15 = *(long *)(param_1 + 0x30);
        iVar12 = *(int *)(param_1 + 0x28);
      }
      *(undefined8 *)(lVar15 + lVar20 * 8) = 0;
      lVar20 = lVar20 + 1;
    } while (lVar20 < iVar12);
  }
  if (*(char *)(param_1 + 0x3f) != '\x02') {
    (**(code **)(**(long **)(param_1 + 8) + 0x80))(*(long **)(param_1 + 8),0);
  }
  *(undefined1 *)(param_1 + 0x46) = 0;
  if (iVar13 == 0x20a) {
    iVar13 = -1;
  }
LAB_01053528:
  *(undefined1 *)(param_1 + 0x3f) = 0;
  return iVar13;
}

