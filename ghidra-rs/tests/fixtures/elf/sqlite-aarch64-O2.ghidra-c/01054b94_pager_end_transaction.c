
int pager_end_transaction(long *param_1,int param_2,int param_3)

{
  uint uVar1;
  char cVar2;
  int iVar3;
  bool bVar4;
  int iVar5;
  int iVar6;
  undefined *puVar7;
  code *pcVar8;
  long *plVar9;
  long lVar10;
  undefined8 *puVar11;
  long lVar12;
  long *plVar13;
  ulong uVar14;
  usize len;
  ____u8 dest;
  long local_48;
  
  if ((*(byte *)((long)param_1 + 0x15) < 2) && (*(byte *)((long)param_1 + 0x16) < 2)) {
    return 0;
  }
  releaseAllSavepoints(param_1);
  puVar11 = (undefined8 *)param_1[10];
  puVar7 = (undefined *)*puVar11;
  if (puVar7 == (undefined *)0x0) {
LAB_01054d4c:
    iVar5 = 0;
  }
  else if (puVar7 == &MemJournalMethods) {
    plVar13 = (long *)puVar11[2];
    while (plVar13 != (long *)0x0) {
      lVar12 = *plVar13;
      if (sqlite3Config != 0) {
        iVar5 = (*DAT_01118580)(plVar13);
        sqlite3Stat = sqlite3Stat - iVar5;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(plVar13);
      plVar13 = (long *)lVar12;
    }
    iVar5 = 0;
    *puVar11 = 0;
  }
  else {
    cVar2 = *(char *)((long)param_1 + 9);
    if (cVar2 == '\x01') {
LAB_01054cdc:
      if (param_2 == 0) {
        bVar4 = (char)param_1[2] != '\0';
        lVar12 = param_1[0xc];
      }
      else {
        bVar4 = true;
        lVar12 = param_1[0xc];
      }
      if (lVar12 == 0) goto LAB_01054e14;
      lVar12 = param_1[0x19];
      if (lVar12 == 0) {
        bVar4 = true;
      }
      if (bVar4) {
        iVar5 = (**(code **)(puVar7 + 0x20))(puVar11,0);
      }
      else {
        iVar5 = (**(code **)(puVar7 + 0x18))(puVar11,zeroJournalHdr_zeroHdr,0x1c,0);
      }
      if (iVar5 == 0) {
        if (*(char *)((long)param_1 + 0xb) == '\0') {
          iVar5 = (**(code **)(*(long *)param_1[10] + 0x28))
                            ((long *)param_1[10],*(byte *)((long)param_1 + 0xe) | 0x10);
        }
        else {
          iVar5 = 0;
        }
        if (((iVar5 == 0) && (0 < lVar12)) &&
           (iVar5 = (**(code **)(*(long *)param_1[10] + 0x30))((long *)param_1[10],&local_48),
           iVar5 == 0)) {
          if (local_48 <= lVar12) goto LAB_01054e14;
          iVar5 = (**(code **)(*(long *)param_1[10] + 0x20))((long *)param_1[10],lVar12);
        }
      }
    }
    else {
      if (cVar2 != '\x03') {
        if ((cVar2 == '\x05') || ((char)param_1[1] == '\0')) {
          lVar12 = param_1[2];
          (**(code **)(puVar7 + 8))(puVar11);
          *puVar11 = 0;
          if ((char)lVar12 == '\0') {
            pcVar8 = *(code **)(*param_1 + 0x30);
            if (pcVar8 != (code *)0x0) {
              iVar5 = (*pcVar8)(*param_1,param_1[0x1b],*(undefined1 *)((long)param_1 + 0xd));
              goto LAB_01054e1c;
            }
          }
          goto LAB_01054d4c;
        }
        goto LAB_01054cdc;
      }
      if (param_1[0xc] != 0) {
        iVar5 = (**(code **)(puVar7 + 0x20))(puVar11,0);
        if (iVar5 == 0) {
          if ((*(char *)((long)param_1 + 0xc) == '\0') || (*(char *)((long)param_1 + 0xe) == '\0'))
          goto LAB_01054e14;
          iVar5 = (**(code **)(*(long *)param_1[10] + 0x28))();
        }
        goto LAB_01054e18;
      }
LAB_01054e14:
      iVar5 = 0;
    }
LAB_01054e18:
    param_1[0xc] = 0;
  }
LAB_01054e1c:
  sqlite3BitvecDestroy(param_1[8]);
  param_1[8] = 0;
  *(undefined4 *)((long)param_1 + 0x34) = 0;
  if (iVar5 == 0) {
    if ((*(char *)((long)param_1 + 0x13) == '\0') && ((char)param_1[2] != '\0')) {
      if ((param_3 != 0) && (*(long *)param_1[9] != 0)) {
        plVar13 = (long *)param_1[0x23];
        iVar6 = *(int *)((long)plVar13 + 0x1c);
        if (iVar6 < 0) {
          lVar12 = (long)(int)plVar13[5] + (long)*(int *)((long)plVar13 + 0x24);
          lVar10 = 0;
          if (lVar12 != 0) {
            lVar10 = ((long)iVar6 * -0x400) / lVar12;
          }
          if (999999999 < lVar10) {
            lVar10 = 1000000000;
          }
          iVar6 = (int)lVar10;
        }
        lVar12 = *plVar13;
        if (lVar12 == 0) {
          lVar10 = 0;
        }
        else {
          lVar10 = 0;
          do {
            lVar12 = *(long *)(lVar12 + 0x38);
            lVar10 = lVar10 + 100;
          } while (lVar12 != 0);
        }
        if (iVar6 != 0) {
          iVar3 = 0;
          if ((long)iVar6 != 0) {
            iVar3 = (int)(lVar10 / (long)iVar6);
          }
          if (0x18 < iVar3) goto LAB_01054e7c;
        }
      }
      plVar13 = (long *)param_1[0x23];
      for (lVar12 = *plVar13; lVar12 != 0; lVar12 = *(long *)(lVar12 + 0x38)) {
        *(ushort *)(lVar12 + 0x34) = *(ushort *)(lVar12 + 0x34) & 0xfff3;
      }
      plVar13[2] = plVar13[1];
    }
    else {
LAB_01054e7c:
      plVar13 = (long *)param_1[0x23];
      puVar11 = (undefined8 *)*plVar13;
      if (puVar11 != (undefined8 *)0x0) {
        do {
          plVar9 = (long *)puVar11[3];
          lVar12 = puVar11[8];
          if ((undefined8 *)plVar9[2] == puVar11) {
            plVar9[2] = lVar12;
            lVar10 = puVar11[7];
            if (lVar10 != 0) goto LAB_01054eb8;
LAB_01054ed4:
            plVar9[1] = lVar12;
            if (lVar12 == 0) {
              *plVar9 = 0;
              *(undefined1 *)((long)plVar9 + 0x2d) = 2;
            }
            else {
LAB_01054edc:
              *(long *)(lVar12 + 0x38) = lVar10;
            }
          }
          else {
            lVar10 = puVar11[7];
            if (lVar10 == 0) goto LAB_01054ed4;
LAB_01054eb8:
            *(long *)(lVar10 + 0x40) = lVar12;
            if (lVar12 != 0) goto LAB_01054edc;
            *plVar9 = lVar10;
          }
          *(ushort *)((long)puVar11 + 0x34) = *(ushort *)((long)puVar11 + 0x34) & 0xfff0 | 1;
          if ((*(short *)((long)puVar11 + 0x36) == 0) && (*(char *)((long)plVar9 + 0x2c) != '\0')) {
            (*DAT_01118630)(plVar9[8],*puVar11,0);
          }
          puVar11 = (undefined8 *)*plVar13;
        } while (puVar11 != (undefined8 *)0x0);
        plVar13 = (long *)param_1[0x23];
      }
    }
    sqlite3PcacheTruncate(plVar13,(int)param_1[4]);
    lVar12 = param_1[0x24];
    if (lVar12 != 0) goto LAB_01054e38;
LAB_01054fe4:
    if ((param_3 != 0) && (iVar5 == 0)) {
      uVar1 = *(uint *)(param_1 + 4);
      if (uVar1 < *(uint *)(param_1 + 5)) {
        lVar12 = *(long *)param_1[9];
        if ((lVar12 != 0) && (*(byte *)((long)param_1 + 0x15) - 4 < 0xfffffffd)) {
          uVar14 = param_1[0x18];
          iVar5 = (**(code **)(lVar12 + 0x30))((long *)param_1[9],&local_48);
          if (iVar5 != 0) goto LAB_01055048;
          len = (usize)(int)uVar14;
          lVar12 = len * uVar1;
          if (local_48 == lVar12) goto LAB_01055044;
          if (lVar12 < local_48) {
            iVar5 = (**(code **)(*(long *)param_1[9] + 0x20))((long *)param_1[9],lVar12);
LAB_010551b0:
            if (iVar5 != 0) goto LAB_01055048;
          }
          else if ((long)(local_48 + len) <= lVar12) {
            dest = (____u8)param_1[0x22];
            fastMemset(dest,0,len);
            iVar5 = (**(code **)(*(long *)param_1[9] + 0x18))
                              ((long *)param_1[9],dest,uVar14 & 0xffffffff,lVar12 - len);
            goto LAB_010551b0;
          }
          iVar5 = 0;
          *(uint *)(param_1 + 5) = uVar1;
          goto LAB_01055048;
        }
      }
LAB_01055044:
      iVar5 = 0;
    }
  }
  else {
    lVar12 = param_1[0x24];
    if (lVar12 == 0) goto LAB_01054fe4;
LAB_01054e38:
    if (*(char *)(lVar12 + 0x40) != '\0') {
      if (*(char *)(lVar12 + 0x3f) == '\0') {
        (**(code **)(**(long **)(lVar12 + 8) + 0x70))(*(long **)(lVar12 + 8),0,1,9);
      }
      *(undefined1 *)(lVar12 + 0x40) = 0;
      *(undefined4 *)(lVar12 + 0x7c) = 0;
      *(undefined1 *)(lVar12 + 0x43) = 0;
    }
  }
LAB_01055048:
  if ((param_3 != 0) && (iVar5 == 0)) {
    lVar12 = *(long *)param_1[9];
    if ((lVar12 == 0) ||
       (iVar5 = (**(code **)(lVar12 + 0x50))((long *)param_1[9],0x16,0), iVar5 == 0xc)) {
      iVar5 = 0;
    }
  }
  if ((char)param_1[1] == '\0') {
    lVar12 = param_1[0x24];
    if (lVar12 == 0) {
LAB_01055108:
      lVar12 = *(long *)param_1[9];
      if (lVar12 == 0) {
        iVar6 = 0;
      }
      else {
        if (*(char *)((long)param_1 + 0x11) == '\0') {
          iVar6 = (**(code **)(lVar12 + 0x40))((long *)param_1[9],1);
        }
        else {
          iVar6 = 0;
        }
        if (*(char *)((long)param_1 + 0x16) != '\x05') {
          *(undefined1 *)((long)param_1 + 0x16) = 1;
        }
      }
      *(char *)((long)param_1 + 0x17) = (char)param_1[2];
      goto LAB_01055088;
    }
    if (*(char *)(lVar12 + 0x3f) != '\0') {
      *(undefined1 *)(lVar12 + 0x3f) = 0;
      iVar6 = (**(code **)(**(long **)(lVar12 + 8) + 0x70))
                        (*(long **)(lVar12 + 8),*(short *)(lVar12 + 0x3c) + 3,1,6);
      if (iVar6 != 0) {
        iVar6 = 0;
        *(undefined1 *)(lVar12 + 0x3f) = 1;
        goto LAB_01055088;
      }
      if (*(char *)(lVar12 + 0x3f) == '\0') goto LAB_01055108;
    }
  }
  iVar6 = 0;
LAB_01055088:
  *(undefined1 *)(param_1 + 3) = 0;
  if (iVar5 != 0) {
    iVar6 = iVar5;
  }
  *(undefined1 *)((long)param_1 + 0x15) = 1;
  return iVar6;
}

