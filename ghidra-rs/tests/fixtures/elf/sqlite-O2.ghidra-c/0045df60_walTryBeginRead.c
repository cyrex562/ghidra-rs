
int walTryBeginRead(long *param_1,undefined4 *param_2,int param_3,int param_4)

{
  ushort uVar1;
  uint uVar2;
  long lVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  long lVar7;
  long lVar8;
  uint *puVar9;
  uint uVar10;
  uint uVar11;
  long lVar12;
  int iVar13;
  undefined2 uVar14;
  long *plVar15;
  long lVar16;
  long in_FS_OFFSET;
  undefined1 local_80 [4];
  int local_7c;
  long local_78;
  undefined1 local_70 [8];
  undefined1 local_68 [16];
  long local_58;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (5 < param_4) {
    iVar5 = 0xf;
    if (100 < param_4) goto LAB_0045e0c6;
    (**(code **)(*param_1 + 0x70))(*param_1);
  }
  if (param_3 != 0) {
    uVar11 = *(uint *)(param_1 + 0xb);
    iVar5 = 0;
    plVar15 = *(long **)param_1[6];
    goto LAB_0045dfca;
  }
  if (*(char *)((long)param_1 + 0x46) == '\0') {
    iVar5 = walIndexReadHdr(param_1);
    if (iVar5 == 5) {
      if ((*(long *)param_1[6] != 0) && (*(char *)((long)param_1 + 0x3f) == '\0')) {
        iVar6 = (**(code **)(*(long *)param_1[1] + 0x70))((long *)param_1[1],2,1,6);
        if (iVar6 != 0) {
          iVar5 = 0x105;
          if (iVar6 != 5) {
            iVar5 = iVar6;
          }
          goto LAB_0045e0c6;
        }
        if (*(char *)((long)param_1 + 0x3f) == '\0') {
          (**(code **)(*(long *)param_1[1] + 0x70))((long *)param_1[1],2,1,5);
        }
      }
      goto LAB_0045e0c0;
    }
    if (iVar5 != 0) goto LAB_0045e0c6;
    if (*(char *)((long)param_1 + 0x46) != '\0') goto LAB_0045e0fa;
    plVar15 = *(long **)param_1[6];
    uVar11 = *(uint *)(param_1 + 0xb);
    iVar5 = 0;
    if (*(uint *)(plVar15 + 0xc) != uVar11) {
LAB_0045dfca:
      puVar9 = (uint *)(plVar15 + 0xd);
      iVar4 = 1;
      iVar6 = 0;
      uVar10 = 0;
      do {
        uVar2 = *puVar9;
        if (uVar10 <= uVar2) {
          if (uVar2 <= uVar11) {
            uVar10 = uVar2;
            iVar6 = iVar4;
          }
        }
        iVar4 = iVar4 + 1;
        puVar9 = puVar9 + 1;
      } while (iVar4 != 5);
      if ((*(byte *)((long)param_1 + 0x42) & 2) == 0) {
        if (uVar10 < uVar11) {
LAB_0045e1d0:
          iVar13 = 1;
          do {
            iVar4 = iVar13 + 3;
            if ((*(char *)((long)param_1 + 0x3f) != '\0') ||
               (iVar5 = (**(code **)(*(long *)param_1[1] + 0x70))((long *)param_1[1],iVar4,1,10),
               iVar5 == 0)) {
              *(uint *)((long)plVar15 + (long)iVar13 * 4 + 100) = uVar11;
              lVar7 = (long)iVar13 * 4;
              if (*(char *)((long)param_1 + 0x3f) != '\0') goto LAB_0045e054;
              (**(code **)(*(long *)param_1[1] + 0x70))((long *)param_1[1],iVar4,1,9);
              uVar10 = uVar11;
              goto LAB_0045e025;
            }
            if (iVar5 != 5) goto LAB_0045e0c6;
            iVar13 = iVar13 + 1;
          } while (iVar13 != 5);
          if (iVar6 == 0) goto LAB_0045e0c0;
          goto LAB_0045e195;
        }
        iVar4 = iVar6 + 3;
        iVar13 = iVar6;
        if (iVar6 == 0) goto LAB_0045e1d0;
      }
      else {
        if (iVar6 == 0) {
          if (iVar5 != 5) {
            iVar5 = 0x508;
            goto LAB_0045e0c6;
          }
          goto LAB_0045e0c0;
        }
LAB_0045e195:
        iVar4 = iVar6 + 3;
        iVar13 = iVar6;
      }
LAB_0045e025:
      if ((*(char *)((long)param_1 + 0x3f) == '\0') &&
         (iVar5 = (**(code **)(*(long *)param_1[1] + 0x70))((long *)param_1[1],iVar4,1,6),
         iVar5 != 0)) {
        if (iVar5 != 5) goto LAB_0045e0c6;
      }
      else {
        lVar7 = (long)iVar13 << 2;
        uVar11 = uVar10;
LAB_0045e054:
        uVar14 = (undefined2)iVar13;
        *(int *)(param_1 + 0xf) = (int)plVar15[0xc] + 1;
        if (*(char *)((long)param_1 + 0x3f) != '\x02') {
          (**(code **)(*(long *)param_1[1] + 0x78))();
        }
        if ((((*(uint *)((long)plVar15 + lVar7 + 100) == uVar11) &&
             (plVar15 = *(long **)param_1[6], !(*plVar15 != param_1[9] || plVar15[1] != param_1[10])
             )) && (!(plVar15[2] != param_1[0xb] || plVar15[3] != param_1[0xc]))) &&
           (!(plVar15[4] != param_1[0xd] || plVar15[5] != param_1[0xe]))) goto LAB_0045e312;
        if (*(char *)((long)param_1 + 0x3f) == '\0') {
          (**(code **)(*(long *)param_1[1] + 0x70))((long *)param_1[1],iVar4,1,5);
        }
      }
LAB_0045e0c0:
      iVar5 = -1;
      goto LAB_0045e0c6;
    }
    if (*(char *)((long)param_1 + 0x3f) == '\0') {
      iVar5 = (**(code **)(*(long *)param_1[1] + 0x70))((long *)param_1[1],3,1,6);
      if (*(char *)((long)param_1 + 0x3f) != '\x02') {
        (**(code **)(*(long *)param_1[1] + 0x78))();
      }
      if (iVar5 != 0) {
        if (iVar5 != 5) goto LAB_0045e0c6;
        uVar11 = *(uint *)(param_1 + 0xb);
        iVar5 = 5;
        goto LAB_0045dfca;
      }
LAB_0045e3ce:
      plVar15 = *(long **)param_1[6];
      if (((*plVar15 != param_1[9] || plVar15[1] != param_1[10]) ||
          (plVar15[2] != param_1[0xb] || plVar15[3] != param_1[0xc])) ||
         (plVar15[4] != param_1[0xd] || plVar15[5] != param_1[0xe])) {
        if (*(char *)((long)param_1 + 0x3f) == '\0') {
          (**(code **)(*(long *)param_1[1] + 0x70))((long *)param_1[1],3,1,5);
        }
        goto LAB_0045e0c0;
      }
    }
    else {
      if (*(char *)((long)param_1 + 0x3f) != '\x02') {
        (**(code **)(*(long *)param_1[1] + 0x78))();
        goto LAB_0045e3ce;
      }
      if (((*plVar15 != param_1[9] || plVar15[1] != param_1[10]) ||
          (plVar15[2] != param_1[0xb] || plVar15[3] != param_1[0xc])) ||
         (plVar15[4] != param_1[0xd] || plVar15[5] != param_1[0xe])) goto LAB_0045e0c0;
    }
    uVar14 = 0;
LAB_0045e312:
    *(undefined2 *)((long)param_1 + 0x3c) = uVar14;
LAB_0045e180:
    iVar5 = 0;
  }
  else {
LAB_0045e0fa:
    if ((*(char *)((long)param_1 + 0x3f) == '\0') &&
       (iVar5 = (**(code **)(*(long *)param_1[1] + 0x70))((long *)param_1[1],3,1,6), iVar5 != 0)) {
      if (iVar5 == 5) goto LAB_0045e425;
      sqlite3_free(0);
    }
    else {
      *(undefined2 *)((long)param_1 + 0x3c) = 0;
      iVar5 = (**(code **)(*(long *)param_1[1] + 0x68))((long *)param_1[1],0,0x8000,0,local_70);
      if (iVar5 != 0x508) {
        lVar7 = 0;
        if (iVar5 == 8) goto LAB_0045e425;
LAB_0045e167:
        sqlite3_free(lVar7);
        if (iVar5 != 0) goto LAB_0045e430;
        goto LAB_0045e180;
      }
      plVar15 = *(long **)param_1[6];
      lVar7 = plVar15[1];
      param_1[9] = *plVar15;
      param_1[10] = lVar7;
      lVar7 = plVar15[3];
      param_1[0xb] = plVar15[2];
      param_1[0xc] = lVar7;
      lVar7 = plVar15[5];
      param_1[0xd] = plVar15[4];
      param_1[0xe] = lVar7;
      iVar5 = (**(code **)(*(long *)param_1[2] + 0x30))((long *)param_1[2],&local_78);
      if (iVar5 == 0) {
        if (local_78 < 0x20) {
          *param_2 = 1;
          lVar7 = 0;
          if ((int)param_1[0xb] == 0) {
LAB_0045e6c8:
            sqlite3_free(lVar7);
            goto LAB_0045e180;
          }
        }
        else {
          iVar5 = (**(code **)(*(long *)param_1[2] + 0x10))((long *)param_1[2],local_68,0x20,0);
          if (iVar5 != 0) goto LAB_0045e6a0;
          if (param_1[0xd] == local_58) {
            uVar1 = *(ushort *)((long)param_1 + 0x56);
            iVar5 = sqlite3_initialize();
            if (iVar5 == 0) {
              iVar6 = uVar1 + 0x18;
              lVar12 = (long)iVar6;
              lVar7 = sqlite3Malloc(lVar12);
              if (lVar7 != 0) {
                lVar8 = ((ulong)*(ushort *)((long)param_1 + 0x56) + 0x18) *
                        (ulong)*(uint *)(param_1 + 0xb) + 0x20;
                lVar16 = lVar8 + lVar12;
                if (lVar16 <= local_78) {
                  lVar3 = param_1[0xc];
                  lVar8 = lVar8 - lVar16;
                  do {
                    iVar5 = (**(code **)(*(long *)param_1[2] + 0x10))
                                      ((long *)param_1[2],lVar7,iVar6,lVar8 + lVar16);
                    if ((iVar5 != 0) ||
                       (iVar4 = walDecodeFrame(param_1,local_80,&local_7c,lVar7 + 0x18,lVar7),
                       iVar4 == 0)) break;
                    if (local_7c != 0) {
                      iVar5 = -1;
                      break;
                    }
                    lVar16 = lVar16 + lVar12;
                  } while (lVar16 <= local_78);
                  param_1[0xc] = lVar3;
                  goto LAB_0045e167;
                }
                goto LAB_0045e6c8;
              }
            }
            sqlite3_free(0);
            iVar5 = 7;
            goto LAB_0045e430;
          }
        }
LAB_0045e425:
        sqlite3_free(0);
        iVar5 = -1;
      }
      else {
LAB_0045e6a0:
        sqlite3_free(0);
      }
    }
LAB_0045e430:
    if (0 < (int)param_1[5]) {
      lVar7 = param_1[6];
      lVar12 = 0;
      do {
        sqlite3_free(*(undefined8 *)(lVar7 + lVar12 * 8));
        lVar7 = param_1[6];
        *(undefined8 *)(lVar7 + lVar12 * 8) = 0;
        lVar12 = lVar12 + 1;
      } while ((int)lVar12 < (int)param_1[5]);
    }
    *(undefined1 *)((long)param_1 + 0x46) = 0;
    sqlite3WalEndReadTransaction(param_1);
    *param_2 = 1;
  }
LAB_0045e0c6:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar5;
}

