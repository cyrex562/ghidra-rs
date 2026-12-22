
uint balance(char *param_1)

{
  char cVar1;
  short sVar2;
  ushort uVar3;
  int iVar4;
  long lVar5;
  long lVar6;
  uint uVar7;
  uint uVar8;
  int iVar9;
  ulong uVar10;
  long lVar11;
  long lVar12;
  ulong uVar13;
  char *pcVar14;
  char *pcVar15;
  char *pcVar16;
  char *pcVar17;
  undefined8 *puVar18;
  undefined8 *puVar19;
  int iVar20;
  long in_FS_OFFSET;
  byte bVar21;
  long local_f0;
  ushort local_d2;
  uint local_d0;
  uint local_cc;
  uint local_c8;
  undefined4 uStack_c4;
  char *local_c0;
  undefined4 local_b8 [2];
  long local_b0;
  char **local_a8;
  ushort *local_a0;
  undefined8 local_98;
  undefined4 local_68;
  undefined1 local_4d [4];
  char local_49 [9];
  long local_40;
  
  bVar21 = 0;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_f0 = 0;
  iVar4 = *(int *)(*(long *)(param_1 + 0x20) + 0x38);
LAB_0045a0e0:
  do {
    lVar5 = *(long *)(param_1 + 0x88);
    if ((*(int *)(lVar5 + 0x14) < 0) && (iVar20 = btreeComputeFreeSpace(lVar5), iVar20 != 0)) {
LAB_0045a10e:
      uVar8 = 0;
      goto LAB_0045a111;
    }
    if (*(char *)(lVar5 + 0xc) == '\0') {
      if ((*(int *)(lVar5 + 0x14) <= (int)((uint)(iVar4 * 2) / 3)) ||
         (iVar20 = (int)param_1[0x54], iVar20 == 0)) goto LAB_0045a10e;
    }
    else {
      iVar20 = (int)param_1[0x54];
      if (iVar20 == 0) {
        for (pcVar14 = *(char **)(*(long *)(param_1 + 0x20) + 0x10); pcVar14 != (char *)0x0;
            pcVar14 = *(char **)(pcVar14 + 0x28)) {
          if (((pcVar14 != param_1) && (*pcVar14 == '\0')) &&
             (*(long *)(pcVar14 + 0x88) == *(long *)(param_1 + 0x88))) {
            uVar8 = 0xb;
            sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x1217b,
                        "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
            goto LAB_0045a111;
          }
        }
        lVar11 = *(long *)(lVar5 + 0x48);
        local_c8 = 0;
        local_c0 = (char *)0x0;
        uVar8 = sqlite3PagerWrite(*(undefined8 *)(lVar5 + 0x70));
        if (uVar8 != 0) {
          param_1[0x98] = '\0';
          param_1[0x99] = '\0';
          param_1[0x9a] = '\0';
          param_1[0x9b] = '\0';
          param_1[0x9c] = '\0';
          param_1[0x9d] = '\0';
          param_1[0x9e] = '\0';
          param_1[0x9f] = '\0';
          goto LAB_0045a111;
        }
        local_cc = allocateBtreePage(lVar11,&local_c0,&local_c8,*(undefined4 *)(lVar5 + 4),0);
        pcVar14 = local_c0;
        if (local_cc == 0) {
          copyNodeContent_part_0(lVar5,local_c0,&local_cc);
          if (*(char *)(lVar11 + 0x21) != '\0') {
LAB_0045a4f1:
            ptrmapPut(lVar11,local_c8,5,*(undefined4 *)(lVar5 + 4));
          }
          if (local_cc == 0) {
            uVar10 = (ulong)*(byte *)(lVar5 + 0xc);
            uVar13 = uVar10 * 2;
            uVar8 = (uint)uVar13;
            if (uVar8 < 8) {
              if ((uVar13 & 4) == 0) {
                if (uVar8 != 0) {
                  pcVar14[0x1c] = *(char *)(lVar5 + 0x1c);
                  if ((uVar13 & 2) == 0) goto LAB_0045a2e9;
                  *(undefined2 *)(pcVar14 + uVar13 + 0x1a) = *(undefined2 *)(lVar5 + 0x1a + uVar13);
                  uVar10 = (ulong)*(byte *)(lVar5 + 0xc);
                }
              }
              else {
                *(undefined4 *)(pcVar14 + 0x1c) = *(undefined4 *)(lVar5 + 0x1c);
                *(undefined4 *)(pcVar14 + uVar13 + 0x18) = *(undefined4 *)(lVar5 + 0x18 + uVar13);
                uVar10 = (ulong)*(byte *)(lVar5 + 0xc);
              }
            }
            else {
              *(undefined8 *)(pcVar14 + 0x1c) = *(undefined8 *)(lVar5 + 0x1c);
              *(undefined8 *)(pcVar14 + uVar13 + 0x14) = *(undefined8 *)(lVar5 + 0x14 + uVar13);
              puVar18 = (undefined8 *)
                        ((lVar5 + 0x1c) -
                        (long)(pcVar14 +
                              (0x1c - (long)((ulong)(pcVar14 + 0x24) & 0xfffffffffffffff8))));
              puVar19 = (undefined8 *)((ulong)(pcVar14 + 0x24) & 0xfffffffffffffff8);
              for (uVar13 = (ulong)((int)(pcVar14 +
                                         (0x1c - (long)((ulong)(pcVar14 + 0x24) & 0xfffffffffffffff8
                                                       ))) + uVar8 >> 3); uVar13 != 0;
                  uVar13 = uVar13 - 1) {
                *puVar19 = *puVar18;
                puVar18 = puVar18 + (ulong)bVar21 * -2 + 1;
                puVar19 = puVar19 + (ulong)bVar21 * -2 + 1;
              }
LAB_0045a2e9:
              uVar10 = (ulong)*(byte *)(lVar5 + 0xc);
            }
            lVar11 = uVar10 * 8;
            uVar8 = (uint)lVar11;
            if (uVar8 < 8) {
              if (uVar8 != 0) {
                pcVar14[0x28] = *(char *)(lVar5 + 0x28);
              }
            }
            else {
              *(undefined8 *)(pcVar14 + 0x28) = *(undefined8 *)(lVar5 + 0x28);
              *(undefined8 *)(pcVar14 + lVar11 + 0x20) = *(undefined8 *)(lVar5 + 0x20 + lVar11);
              puVar18 = (undefined8 *)
                        ((lVar5 + 0x28) -
                        (long)(pcVar14 +
                              (0x28 - (long)((ulong)(pcVar14 + 0x30) & 0xfffffffffffffff8))));
              puVar19 = (undefined8 *)((ulong)(pcVar14 + 0x30) & 0xfffffffffffffff8);
              for (uVar13 = (ulong)(uVar8 + (int)(pcVar14 +
                                                 (0x28 - (long)((ulong)(pcVar14 + 0x30) &
                                                               0xfffffffffffffff8))) >> 3);
                  uVar13 != 0; uVar13 = uVar13 - 1) {
                *puVar19 = *puVar18;
                puVar18 = puVar18 + (ulong)bVar21 * -2 + 1;
                puVar19 = puVar19 + (ulong)bVar21 * -2 + 1;
              }
            }
            pcVar14[0xc] = *(char *)(lVar5 + 0xc);
            zeroPage(lVar5,**(byte **)(pcVar14 + 0x50) & 0xf7);
            *(uint *)(*(long *)(lVar5 + 0x50) + 8 + (ulong)*(byte *)(lVar5 + 9)) =
                 local_c8 >> 0x18 | (local_c8 & 0xff0000) >> 8 | (local_c8 & 0xff00) << 8 |
                 local_c8 << 0x18;
            param_1[0x54] = '\x01';
            param_1[0x56] = '\0';
            param_1[0x57] = '\0';
            param_1[0x58] = '\0';
            param_1[0x59] = '\0';
            *(char **)(param_1 + 0x88) = pcVar14;
            *(long *)(param_1 + 0x90) = lVar5;
            *(char **)(param_1 + 0x98) = pcVar14;
            goto LAB_0045a0e0;
          }
        }
        else if (*(char *)(lVar11 + 0x21) != '\0') goto LAB_0045a4f1;
        uVar8 = local_cc;
        param_1[0x98] = '\0';
        param_1[0x99] = '\0';
        param_1[0x9a] = '\0';
        param_1[0x9b] = '\0';
        param_1[0x9c] = '\0';
        param_1[0x9d] = '\0';
        param_1[0x9e] = '\0';
        param_1[0x9f] = '\0';
        if (pcVar14 != (char *)0x0) {
          sqlite3PagerUnrefNotNull(*(undefined8 *)(pcVar14 + 0x70));
        }
        goto LAB_0045a111;
      }
    }
    lVar11 = *(long *)(param_1 + (long)(iVar20 + -1) * 8 + 0x90);
    sVar2 = *(short *)(param_1 + (long)(iVar20 + -1) * 2 + 0x58);
    uVar8 = sqlite3PagerWrite(*(undefined8 *)(lVar11 + 0x70));
    if (uVar8 != 0) {
LAB_0045a1fc:
      *(undefined1 *)(lVar5 + 0xc) = 0;
      sqlite3PagerUnrefNotNull(*(undefined8 *)(lVar5 + 0x70));
      cVar1 = param_1[0x54];
      param_1[0x54] = cVar1 + -1;
      *(undefined8 *)(param_1 + 0x88) =
           *(undefined8 *)(param_1 + (long)(char)(cVar1 + -1) * 8 + 0x90);
      goto LAB_0045a111;
    }
    if ((*(int *)(lVar11 + 0x14) < 0) && (iVar9 = btreeComputeFreeSpace(lVar11), iVar9 != 0)) {
      uVar8 = 0xb;
      goto LAB_0045a1fc;
    }
    if ((((*(char *)(lVar5 + 2) == '\0') || (*(char *)(lVar5 + 0xc) != '\x01')) ||
        (*(short *)(lVar5 + 0x1c) != *(short *)(lVar5 + 0x18))) ||
       ((*(int *)(lVar11 + 4) == 1 || (sVar2 != *(short *)(lVar11 + 0x18))))) {
      lVar12 = pcache1Alloc(*(undefined4 *)(*(long *)(param_1 + 0x20) + 0x34));
      uVar8 = balance_nonroot(lVar11,sVar2,lVar12,iVar20 == 1);
      if (local_f0 != 0) {
        pcache1Free(local_f0);
      }
      local_f0 = lVar12;
    }
    else if (*(short *)(lVar5 + 0x18) == 0) {
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x11d3a);
LAB_0045a79c:
      uVar8 = 0xb;
    }
    else {
      lVar12 = *(long *)(lVar5 + 0x48);
      uVar8 = allocateBtreePage(lVar12,&local_c8,&local_cc,0,0);
      if (uVar8 == 0) {
        local_c0 = *(char **)(lVar5 + 0x28);
        local_d2 = (**(code **)(lVar5 + 0x78))(lVar5);
        lVar6 = CONCAT44(uStack_c4,local_c8);
        zeroPage(lVar6,0xd);
        local_a8 = &local_c0;
        local_a0 = &local_d2;
        local_98 = *(undefined8 *)(lVar5 + 0x58);
        local_b8[0] = 1;
        local_68 = 2;
        local_b0 = lVar5;
        local_d0 = rebuildPage(local_b8,0,1,lVar6);
        uVar7 = local_cc;
        if (local_d0 != 0) {
          if (lVar6 != 0) {
            sqlite3PagerUnrefNotNull(*(undefined8 *)(lVar6 + 0x70));
          }
          goto LAB_0045a79c;
        }
        *(uint *)(lVar6 + 0x14) =
             ((-2 - (uint)local_d2) - (uint)*(ushort *)(lVar6 + 0x12)) + *(int *)(lVar12 + 0x38);
        if ((*(char *)(lVar12 + 0x21) != '\0') &&
           (ptrmapPut(lVar12,local_cc,5,*(undefined4 *)(lVar11 + 4),&local_d0),
           *(ushort *)(lVar6 + 0x10) < local_d2)) {
          ptrmapPutOvflPtr(lVar6,lVar6,local_c0,&local_d0);
        }
        uVar3 = *(ushort *)
                 (*(long *)(lVar5 + 0x60) + (long)(int)((uint)*(ushort *)(lVar5 + 0x18) * 2 + -2));
        pcVar16 = (char *)((ulong)((uVar3 << 8 | uVar3 >> 8) & *(ushort *)(lVar5 + 0x1a)) +
                          *(long *)(lVar5 + 0x50));
        pcVar14 = pcVar16;
        do {
          pcVar17 = pcVar14;
          if (-1 < *pcVar17) break;
          pcVar14 = pcVar17 + 1;
        } while (pcVar17 + 1 < pcVar16 + 9);
        pcVar14 = local_49;
        pcVar16 = pcVar17 + 2;
        do {
          local_c0 = pcVar16;
          cVar1 = local_c0[-1];
          pcVar15 = pcVar14 + 1;
          *pcVar14 = cVar1;
          if (-1 < cVar1) break;
          pcVar14 = pcVar15;
          pcVar16 = local_c0 + 1;
        } while (local_c0 < pcVar17 + 10);
        if (local_d0 == 0) {
          insertCell(lVar11,*(undefined2 *)(lVar11 + 0x18),local_4d,(int)pcVar15 - (int)local_4d,0,
                     *(undefined4 *)(lVar5 + 4),&local_d0);
        }
        uVar8 = local_d0;
        *(uint *)(*(long *)(lVar11 + 0x50) + 8 + (ulong)*(byte *)(lVar11 + 9)) =
             uVar7 >> 0x18 | (uVar7 & 0xff0000) >> 8 | (uVar7 & 0xff00) << 8 | uVar7 << 0x18;
        sqlite3PagerUnrefNotNull(*(undefined8 *)(lVar6 + 0x70));
      }
    }
    *(undefined1 *)(lVar5 + 0xc) = 0;
    sqlite3PagerUnrefNotNull(*(undefined8 *)(lVar5 + 0x70));
    cVar1 = param_1[0x54];
    param_1[0x54] = cVar1 + -1;
    *(undefined8 *)(param_1 + 0x88) = *(undefined8 *)(param_1 + (long)(char)(cVar1 + -1) * 8 + 0x90)
    ;
    if (uVar8 != 0) {
LAB_0045a111:
      if (local_f0 != 0) {
        pcache1Free(local_f0);
      }
      if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
        __stack_chk_fail();
      }
      return uVar8;
    }
  } while( true );
}

