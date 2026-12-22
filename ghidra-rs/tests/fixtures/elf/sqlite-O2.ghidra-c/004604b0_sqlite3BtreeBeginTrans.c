
ulong sqlite3BtreeBeginTrans(long *param_1,int param_2,uint *param_3)

{
  undefined4 uVar1;
  long *plVar2;
  long lVar3;
  undefined8 *puVar4;
  long *plVar5;
  char cVar6;
  byte bVar7;
  ushort uVar8;
  int iVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  long lVar13;
  short sVar14;
  long lVar15;
  uint uVar16;
  ulong uVar17;
  long in_FS_OFFSET;
  long local_48;
  long local_40;
  
  lVar13 = *param_1;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  plVar2 = (long *)param_1[1];
  plVar2[1] = lVar13;
  lVar3 = *plVar2;
  if ((char)param_1[2] == '\x02') {
    if (param_3 != (uint *)0x0) {
      uVar11 = *(uint *)(*(long *)(plVar2[3] + 0x50) + 0x28);
      *param_3 = uVar11 >> 0x18 | (uVar11 & 0xff0000) >> 8 | (uVar11 & 0xff00) << 8 | uVar11 << 0x18
      ;
    }
    if (param_2 != 0) goto LAB_004607c6;
    uVar17 = 0;
  }
  else if (((char)param_1[2] == '\x01') && (param_2 == 0)) {
    if (param_3 != (uint *)0x0) {
      uVar11 = *(uint *)(*(long *)(plVar2[3] + 0x50) + 0x28);
      *param_3 = uVar11 >> 0x18 | (uVar11 & 0xff0000) >> 8 | (uVar11 & 0xff00) << 8 | uVar11 << 0x18
      ;
    }
LAB_004607e0:
    uVar17 = 0;
  }
  else {
    uVar8 = *(ushort *)(plVar2 + 5);
    if (((*(byte *)(lVar13 + 0x33) & 2) == 0) || (*(char *)(lVar3 + 0x12) != '\0')) {
      if ((uVar8 & 1) == 0) goto LAB_00460517;
      if (param_2 != 0) {
LAB_004605e3:
        uVar17 = 8;
        goto LAB_00460895;
      }
LAB_0046056a:
      if ((uVar8 & 0x80) == 0) goto LAB_00460585;
LAB_00460572:
      lVar13 = *(long *)plVar2[0x10];
LAB_0046057c:
      if (lVar13 == 0) goto LAB_00460585;
    }
    else {
      uVar8 = uVar8 & 0xfffe;
      *(ushort *)(plVar2 + 5) = uVar8;
LAB_00460517:
      if (param_2 == 0) goto LAB_0046056a;
      if ((*(char *)((long)plVar2 + 0x24) == '\x02') || ((uVar8 & 0x80) != 0)) goto LAB_00460572;
      if (1 < param_2) {
        for (puVar4 = (undefined8 *)plVar2[0xf]; puVar4 != (undefined8 *)0x0;
            puVar4 = (undefined8 *)puVar4[2]) {
          if ((long *)*puVar4 != param_1) {
            lVar13 = *(long *)*puVar4;
            goto LAB_0046057c;
          }
        }
      }
LAB_00460585:
      iVar9 = querySharedCacheTableLock(param_1,1,1);
      if (iVar9 == 0) {
        uVar8 = *(ushort *)(plVar2 + 5);
        *(ushort *)(plVar2 + 5) = uVar8 & 0xffef;
        if ((int)plVar2[8] == 0) {
          *(ushort *)(plVar2 + 5) = uVar8 | 0x10;
        }
        lVar13 = plVar2[3];
        if (lVar13 == 0) goto LAB_00460680;
        if (param_2 != 0) {
LAB_004605cf:
          if ((*(byte *)(plVar2 + 5) & 1) != 0) {
            if (*(char *)((long)plVar2 + 0x24) == '\0') {
              uVar11 = 8;
              uVar17 = 8;
              goto LAB_00460822;
            }
            goto LAB_004605e3;
          }
          uVar17 = (ulong)*(uint *)(lVar3 + 0x30);
          if (*(uint *)(lVar3 + 0x30) != 0) goto LAB_00460a30;
          *(bool *)(lVar3 + 0x1a) = *(char *)(*param_1 + 0x62) == '\x02';
          if (*(char *)(lVar3 + 0x15) != '\x01') goto LAB_004608f5;
          lVar13 = *(long *)(lVar3 + 0x120);
          if (lVar13 == 0) {
            uVar11 = pagerLockDb(lVar3,2);
            uVar17 = (ulong)uVar11;
            if (uVar11 == 0) {
              if (1 < param_2) {
                uVar11 = pager_wait_on_lock(lVar3,4);
                uVar17 = (ulong)uVar11;
              }
              if ((int)uVar17 == 0) goto LAB_00460dd3;
            }
LAB_00460a30:
            if ((int)uVar17 != 0x205) goto LAB_0046080b;
          }
          else {
            if (*(char *)(lVar3 + 8) == '\0') {
LAB_004609f8:
              if (*(char *)(lVar13 + 0x42) != '\0') {
LAB_00460d4b:
                uVar17 = 8;
                if ((*(char *)((long)plVar2 + 0x24) != '\0') || (plVar2[3] == 0)) goto LAB_00460895;
                lVar3 = *(long *)(plVar2[3] + 0x70);
                plVar2[3] = 0;
                lVar3 = *(long *)(lVar3 + 0x28);
                sqlite3PcacheRelease();
                if (*(int *)(*(long *)(lVar3 + 0x118) + 0x18) != 0) goto LAB_004605e3;
                pagerUnlockAndRollback(lVar3);
                goto LAB_00460895;
              }
              if (*(char *)(lVar13 + 0x3f) == '\0') {
                uVar11 = (**(code **)(**(long **)(lVar13 + 8) + 0x70))
                                   (*(long **)(lVar13 + 8),0,1,10);
                uVar17 = (ulong)uVar11;
                if (uVar11 != 0) goto LAB_00460a30;
              }
            }
            else {
              if (*(char *)(lVar13 + 0x3f) == '\0') {
                uVar11 = pagerLockDb(lVar3,4);
                uVar17 = (ulong)uVar11;
                if (uVar11 != 0) goto LAB_00460a30;
                lVar13 = *(long *)(lVar3 + 0x120);
                if (*(char *)(lVar13 + 0x3f) == '\0') {
                  (**(code **)(**(long **)(lVar13 + 8) + 0x70))
                            (*(long **)(lVar13 + 8),*(short *)(lVar13 + 0x3c) + 3,1,5);
                }
                *(undefined1 *)(lVar13 + 0x3f) = 1;
                lVar13 = *(long *)(lVar3 + 0x120);
                goto LAB_004609f8;
              }
              if (*(char *)(lVar13 + 0x42) != '\0') goto LAB_00460d4b;
            }
            *(undefined1 *)(lVar13 + 0x40) = 1;
            plVar5 = (long *)**(long **)(lVar13 + 0x30);
            if (((*(long *)(lVar13 + 0x48) == *plVar5 && *(long *)(lVar13 + 0x50) == plVar5[1]) &&
                (*(long *)(lVar13 + 0x58) == plVar5[2] && *(long *)(lVar13 + 0x60) == plVar5[3])) &&
               (*(long *)(lVar13 + 0x68) == plVar5[4] && *(long *)(lVar13 + 0x70) == plVar5[5])) {
LAB_00460dd3:
              uVar1 = *(undefined4 *)(lVar3 + 0x20);
              *(undefined1 *)(lVar3 + 0x15) = 2;
              *(undefined8 *)(lVar3 + 0x60) = 0;
              *(undefined4 *)(lVar3 + 0x2c) = uVar1;
              *(ulong *)(lVar3 + 0x24) = CONCAT44(uVar1,uVar1);
LAB_004608f5:
              uVar11 = newDatabase(plVar2);
              uVar17 = (ulong)uVar11;
              goto LAB_00460802;
            }
            if (*(char *)(lVar13 + 0x3f) == '\0') {
              (**(code **)(**(long **)(lVar13 + 8) + 0x70))(*(long **)(lVar13 + 8),0,1,9);
            }
            *(undefined1 *)(lVar13 + 0x40) = 0;
          }
          if (*(char *)((long)plVar2 + 0x24) == '\0') {
            uVar17 = 5;
            if (plVar2[3] == 0) goto LAB_00460860;
            lVar13 = *(long *)(plVar2[3] + 0x70);
            plVar2[3] = 0;
            lVar13 = *(long *)(lVar13 + 0x28);
            sqlite3PcacheRelease();
            if (*(int *)(*(long *)(lVar13 + 0x118) + 0x18) != 0) {
              cVar6 = *(char *)((long)plVar2 + 0x24);
              uVar17 = 5;
              goto LAB_0046085c;
            }
            uVar17 = 5;
            pagerUnlockAndRollback(lVar13);
LAB_00460858:
            cVar6 = *(char *)((long)plVar2 + 0x24);
LAB_0046085c:
            if (cVar6 == '\0') {
LAB_00460860:
              do {
                lVar13 = plVar2[1];
                if ((*(code **)(lVar13 + 0x278) == (code *)0x0) || (*(int *)(lVar13 + 0x288) < 0))
                break;
                iVar9 = (**(code **)(lVar13 + 0x278))(*(undefined8 *)(lVar13 + 0x280));
                if (iVar9 == 0) {
                  *(undefined4 *)(lVar13 + 0x288) = 0xffffffff;
                  break;
                }
                *(int *)(lVar13 + 0x288) = *(int *)(lVar13 + 0x288) + 1;
                if (plVar2[3] == 0) {
LAB_00460680:
                  while( true ) {
                    uVar11 = sqlite3PagerSharedLock(*plVar2);
                    uVar17 = (ulong)uVar11;
                    if (uVar11 != 0) break;
                    uVar11 = btreeGetPage(plVar2,1,&local_48,0);
                    lVar13 = local_48;
                    uVar17 = (ulong)uVar11;
                    if (uVar11 != 0) break;
                    plVar5 = *(long **)(local_48 + 0x50);
                    uVar11 = *(uint *)(*plVar2 + 0x20);
                    uVar10 = *(uint *)((long)plVar5 + 0x1c);
                    if (uVar10 != 0) {
                      uVar10 = uVar10 >> 0x18 | (uVar10 & 0xff0000) >> 8 | (uVar10 & 0xff00) << 8 |
                               uVar10 << 0x18;
                      if ((int)plVar5[3] != *(int *)((long)plVar5 + 0x5c)) {
                        uVar10 = uVar11;
                      }
                      if ((*(byte *)(plVar2[1] + 0x33) & 2) == 0) goto LAB_004606da;
LAB_004606e3:
                      uVar16 = *(uint *)(plVar2 + 7);
                      uVar10 = 0;
LAB_004606ea:
                      plVar2[3] = local_48;
                      *(uint *)(plVar2 + 8) = uVar10;
                      *(short *)((long)plVar2 + 0x2e) = (short)uVar16 + -0x23;
                      sVar14 = (short)(((uVar16 - 0xc) * 0x20) / 0xff) + -0x17;
                      iVar9 = ((uVar16 - 0xc) * 0x40) / 0xff - 0x17;
                      *(short *)((long)plVar2 + 0x2c) = sVar14;
                      *(short *)(plVar2 + 6) = sVar14;
                      *(ushort *)((long)plVar2 + 0x2a) = (ushort)iVar9;
                      if (0x7f < (ushort)iVar9) {
                        iVar9 = 0x7f;
                      }
                      *(char *)((long)plVar2 + 0x25) = (char)iVar9;
                      goto LAB_0046073d;
                    }
                    uVar10 = uVar11;
                    if ((*(byte *)(plVar2[1] + 0x33) & 2) != 0) goto LAB_004606e3;
LAB_004606da:
                    if (uVar10 == 0) goto LAB_004606e3;
                    if (*plVar5 != 0x66206574694c5153 || plVar5[1] != 0x332074616d726f) {
LAB_0046092c:
                      uVar11 = 0x1a;
                      uVar17 = 0x1a;
LAB_00460937:
                      lVar13 = *(long *)(*(long *)(lVar13 + 0x70) + 0x28);
                      sqlite3PcacheRelease();
                      if (*(int *)(*(long *)(lVar13 + 0x118) + 0x18) == 0) {
                        pagerUnlockAndRollback(lVar13);
                      }
                      plVar2[3] = 0;
                      if (*(char *)((long)plVar2 + 0x24) != '\0') goto LAB_00460853;
                      goto LAB_00460980;
                    }
                    if (2 < *(byte *)((long)plVar5 + 0x12)) {
                      *(ushort *)(plVar2 + 5) = *(ushort *)(plVar2 + 5) | 1;
                    }
                    if (2 < *(byte *)((long)plVar5 + 0x13)) goto LAB_0046092c;
                    if ((*(byte *)((long)plVar5 + 0x13) != 2) ||
                       ((*(byte *)(plVar2 + 5) & 0x20) != 0)) {
                      if ((*(short *)((long)plVar5 + 0x15) != 0x2040) ||
                         (((*(char *)((long)plVar5 + 0x17) != ' ' ||
                           (uVar12 = (uint)*(byte *)(plVar5 + 2) << 8 |
                                     (uint)*(byte *)((long)plVar5 + 0x11) << 0x10,
                           (uVar12 - 1 & uVar12) != 0)) || (0xfeff < uVar12 - 0x101))))
                      goto LAB_0046092c;
                      *(ushort *)(plVar2 + 5) = *(ushort *)(plVar2 + 5) | 2;
                      bVar7 = *(byte *)((long)plVar5 + 0x14);
                      uVar16 = uVar12 - bVar7;
                      if (uVar12 == *(uint *)((long)plVar2 + 0x34)) {
                        if ((((uint)*(undefined8 *)(plVar2[1] + 0x30) & 0x10000001) != 1) &&
                           (uVar11 < uVar10)) {
                          uVar11 = 0xb;
                          sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x10cb5,
                                      "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a"
                                     );
                          uVar17 = 0xb;
                          goto LAB_00460937;
                        }
                        if (uVar16 < 0x1e0) goto LAB_0046092c;
                        *(uint *)(plVar2 + 7) = uVar16;
                        *(bool *)((long)plVar2 + 0x21) = *(int *)((long)plVar5 + 0x34) != 0;
                        *(bool *)((long)plVar2 + 0x22) = (int)plVar5[8] != 0;
                        goto LAB_004606ea;
                      }
                      lVar13 = *(long *)(*(long *)(local_48 + 0x70) + 0x28);
                      sqlite3PcacheRelease();
                      if (*(int *)(*(long *)(lVar13 + 0x118) + 0x18) == 0) {
                        pagerUnlockAndRollback(lVar13);
                      }
                      *(uint *)(plVar2 + 7) = uVar16;
                      *(uint *)((long)plVar2 + 0x34) = uVar12;
                      if (plVar2[0x11] != 0) {
                        plVar2[0x11] = plVar2[0x11] + -4;
                        pcache1Free();
                        plVar2[0x11] = 0;
                      }
                      uVar11 = sqlite3PagerSetPagesize(*plVar2,(long)plVar2 + 0x34,(uint)bVar7);
                      uVar17 = (ulong)uVar11;
                      if (uVar11 == 0) goto LAB_00460669;
                      break;
                    }
                    uVar11 = sqlite3PagerOpenWal();
                    uVar17 = (ulong)uVar11;
                    if (uVar11 != 0) {
                      uVar11 = uVar11 & 0xff;
                      goto LAB_00460937;
                    }
                    lVar13 = *(long *)(*(long *)(lVar13 + 0x70) + 0x28);
                    sqlite3PcacheRelease();
                    if (*(int *)(*(long *)(lVar13 + 0x118) + 0x18) == 0) {
                      pagerUnlockAndRollback(lVar13);
                    }
LAB_00460669:
                    lVar13 = plVar2[3];
                    if (lVar13 != 0) {
LAB_0046073d:
                      if (param_2 != 0) goto LAB_004605cf;
                      if ((char)param_1[2] == '\0') goto LAB_00460752;
                      bVar7 = *(byte *)((long)plVar2 + 0x24);
                      goto LAB_00460b55;
                    }
                  }
                }
                else {
LAB_00460802:
                  if ((int)uVar17 == 0) goto LAB_00460b40;
                }
LAB_0046080b:
                uVar11 = (uint)uVar17 & 0xff;
                if (*(char *)((long)plVar2 + 0x24) != '\0') goto LAB_00460853;
                lVar13 = plVar2[3];
                if (lVar13 != 0) goto LAB_00460822;
LAB_00460980:
                if (uVar11 != 5) break;
              } while( true );
            }
            goto LAB_00460895;
          }
          uVar17 = 0x205;
          goto LAB_00460895;
        }
LAB_00460b40:
        if ((char)param_1[2] == '\0') {
LAB_00460752:
          *(int *)((long)plVar2 + 0x3c) = *(int *)((long)plVar2 + 0x3c) + 1;
          if (*(char *)((long)param_1 + 0x11) != '\0') {
            *(undefined1 *)((long)param_1 + 0x3c) = 1;
            param_1[8] = plVar2[0xf];
            plVar2[0xf] = (long)(param_1 + 6);
          }
        }
        bVar7 = *(byte *)((long)plVar2 + 0x24);
        if (param_2 == 0) {
LAB_00460b55:
          *(undefined1 *)(param_1 + 2) = 1;
          if (bVar7 == 0) {
            *(undefined1 *)((long)plVar2 + 0x24) = 1;
          }
          if (param_3 != (uint *)0x0) {
            uVar11 = *(uint *)(*(long *)(plVar2[3] + 0x50) + 0x28);
            *param_3 = uVar11 >> 0x18 | (uVar11 & 0xff0000) >> 8 | (uVar11 & 0xff00) << 8 |
                       uVar11 << 0x18;
          }
        }
        else {
          *(undefined1 *)(param_1 + 2) = 2;
          if (bVar7 < 2) {
            *(undefined1 *)((long)plVar2 + 0x24) = 2;
          }
          lVar13 = plVar2[3];
          plVar2[0x10] = (long)param_1;
          uVar8 = *(ushort *)(plVar2 + 5) | 0x40;
          if (param_2 < 2) {
            uVar8 = *(ushort *)(plVar2 + 5) & 0xffbf;
          }
          lVar15 = *(long *)(lVar13 + 0x50);
          *(ushort *)(plVar2 + 5) = uVar8;
          uVar11 = *(uint *)(lVar15 + 0x1c);
          if (*(uint *)(plVar2 + 8) ==
              (uVar11 >> 0x18 | (uVar11 & 0xff0000) >> 8 | (uVar11 & 0xff00) << 8 | uVar11 << 0x18))
          {
            lVar13 = *param_1;
            if (param_3 != (uint *)0x0) {
LAB_004607bf:
              uVar11 = *(uint *)(lVar15 + 0x28);
              *param_3 = uVar11 >> 0x18 | (uVar11 & 0xff0000) >> 8 | (uVar11 & 0xff00) << 8 |
                         uVar11 << 0x18;
            }
          }
          else {
            uVar11 = sqlite3PagerWrite(*(undefined8 *)(lVar13 + 0x70));
            uVar17 = (ulong)uVar11;
            if (uVar11 != 0) goto LAB_00460895;
            uVar11 = *(uint *)(plVar2 + 8);
            *(uint *)(*(long *)(lVar13 + 0x50) + 0x1c) =
                 uVar11 >> 0x18 | (uVar11 & 0xff0000) >> 8 | (uVar11 & 0xff00) << 8 | uVar11 << 0x18
            ;
            lVar13 = *param_1;
            if (param_3 != (uint *)0x0) {
              lVar15 = *(long *)(plVar2[3] + 0x50);
              goto LAB_004607bf;
            }
          }
LAB_004607c6:
          if ((*(int *)(lVar3 + 0x80) < *(int *)(lVar13 + 0x2e0)) && (*(char *)(lVar3 + 10) != '\0')
             ) {
            if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
              uVar17 = pagerOpenSavepoint(lVar3);
              return uVar17;
            }
            goto LAB_00460f17;
          }
        }
        goto LAB_004607e0;
      }
    }
    uVar17 = 0x106;
  }
LAB_00460895:
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return uVar17;
  }
LAB_00460f17:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
LAB_00460822:
  lVar13 = *(long *)(lVar13 + 0x70);
  plVar2[3] = 0;
  lVar13 = *(long *)(lVar13 + 0x28);
  sqlite3PcacheRelease();
  if (*(int *)(*(long *)(lVar13 + 0x118) + 0x18) == 0) {
    pagerUnlockAndRollback(lVar13);
  }
LAB_00460853:
  if (uVar11 != 5) goto LAB_00460895;
  goto LAB_00460858;
}

