
/* WARNING: Type propagation algorithm not settling */

undefined8 sqlite3RowSetTest(long *param_1,int param_2,long param_3)

{
  long *******ppppppplVar1;
  long *plVar2;
  long lVar3;
  long *******ppppppplVar4;
  long *******ppppppplVar5;
  long *plVar6;
  long ******pppppplVar7;
  long *******ppppppplVar8;
  int iVar9;
  long *plVar10;
  undefined1 auStack_78 [8];
  long *******local_70;
  long *******local_68;
  long *******local_60;
  
  if (param_2 == *(int *)((long)param_1 + 0x34)) {
    lVar3 = param_1[5];
    goto joined_r0x01072528;
  }
  ppppppplVar8 = (long *******)param_1[2];
  if (ppppppplVar8 != (long *******)0x0) {
    plVar6 = param_1 + 5;
    if ((*(ushort *)((long)param_1 + 0x32) & 1) == 0) {
      ppppppplVar8 = (long *******)rowSetEntrySort(ppppppplVar8);
    }
    plVar10 = (long *)*plVar6;
    if (plVar10 != (long *)0x0) {
      do {
        if (plVar10[2] == 0) {
          local_68 = (long *******)ppppppplVar8[1];
          ppppppplVar8[1] = (long ******)0x0;
          ppppppplVar8[2] = (long ******)0x0;
          if (local_68 != (long *******)0x0) {
            iVar9 = 1;
            ppppppplVar5 = ppppppplVar8;
            do {
              ppppppplVar8 = local_68;
              local_68 = (long *******)ppppppplVar8[1];
              ppppppplVar8[2] = (long ******)ppppppplVar5;
              pppppplVar7 = (long ******)rowSetNDeepTree(&local_68,iVar9);
              iVar9 = iVar9 + 1;
              ppppppplVar8[1] = pppppplVar7;
              ppppppplVar5 = ppppppplVar8;
            } while (local_68 != (long *******)0x0);
          }
          goto LAB_0107250c;
        }
        plVar6 = plVar10 + 1;
        rowSetTreeToList(plVar10[2],&local_70,auStack_78);
        ppppppplVar5 = (long *******)&local_68;
        plVar10[2] = 0;
        ppppppplVar4 = local_70;
        do {
          pppppplVar7 = *ppppppplVar4;
          ppppppplVar1 = ppppppplVar8;
          while( true ) {
            ppppppplVar8 = ppppppplVar1;
            if ((long)pppppplVar7 <= (long)*ppppppplVar8) break;
            ppppppplVar5[1] = (long ******)ppppppplVar8;
            ppppppplVar5 = ppppppplVar8;
            ppppppplVar1 = (long *******)ppppppplVar8[1];
            if ((long *******)ppppppplVar8[1] == (long *******)0x0) {
              ppppppplVar8 = ppppppplVar4;
              goto LAB_0107239c;
            }
          }
          if ((long)pppppplVar7 < (long)*ppppppplVar8) {
            ppppppplVar5[1] = (long ******)ppppppplVar4;
            ppppppplVar5 = ppppppplVar4;
          }
          ppppppplVar4 = (long *******)ppppppplVar4[1];
        } while (ppppppplVar4 != (long *******)0x0);
LAB_0107239c:
        ppppppplVar5[1] = (long ******)ppppppplVar8;
        plVar10 = (long *)*plVar6;
        ppppppplVar8 = local_60;
      } while (plVar10 != (long *)0x0);
    }
    if ((short)param_1[6] == 0) {
      lVar3 = param_1[1];
      if (0x3f7 < *(ushort *)(lVar3 + 0x19c)) {
        plVar2 = *(long **)(lVar3 + 0x1c0);
        if (plVar2 == (long *)0x0) {
          plVar2 = *(long **)(lVar3 + 0x1b8);
          if (plVar2 == (long *)0x0) {
            *(int *)(lVar3 + 0x1b0) = *(int *)(lVar3 + 0x1b0) + 1;
            goto LAB_0107248c;
          }
          *(long *)(lVar3 + 0x1b8) = *plVar2;
        }
        else {
          *(long *)(lVar3 + 0x1c0) = *plVar2;
        }
        *(int *)(lVar3 + 0x1a8) = *(int *)(lVar3 + 0x1a8) + 1;
LAB_0107249c:
        plVar10 = plVar2 + 1;
        *plVar2 = *param_1;
        *param_1 = (long)plVar2;
        *(undefined2 *)(param_1 + 6) = 0x29;
        param_1[4] = (long)(plVar2 + 4);
        *plVar6 = (long)plVar10;
        goto LAB_010724c0;
      }
      if (*(int *)(lVar3 + 0x198) == 0) {
        *(int *)(lVar3 + 0x1ac) = *(int *)(lVar3 + 0x1ac) + 1;
LAB_0107248c:
        plVar2 = (long *)dbMallocRawFinish(lVar3,0x3f8);
        if (plVar2 != (long *)0x0) goto LAB_0107249c;
      }
      else if (*(char *)(lVar3 + 99) == '\0') goto LAB_0107248c;
      *plVar6 = 0;
    }
    else {
      plVar10 = (long *)param_1[4];
      *(short *)(param_1 + 6) = (short)param_1[6] + -1;
      param_1[4] = (long)(plVar10 + 3);
      *plVar6 = (long)plVar10;
      if (plVar10 != (long *)0x0) {
LAB_010724c0:
        *plVar10 = 0;
        plVar10[1] = 0;
        local_68 = (long *******)ppppppplVar8[1];
        ppppppplVar8[1] = (long ******)0x0;
        ppppppplVar8[2] = (long ******)0x0;
        if (local_68 != (long *******)0x0) {
          iVar9 = 1;
          ppppppplVar5 = ppppppplVar8;
          do {
            ppppppplVar8 = local_68;
            local_68 = (long *******)ppppppplVar8[1];
            ppppppplVar8[2] = (long ******)ppppppplVar5;
            pppppplVar7 = (long ******)rowSetNDeepTree(&local_68,iVar9);
            iVar9 = iVar9 + 1;
            ppppppplVar8[1] = pppppplVar7;
            ppppppplVar5 = ppppppplVar8;
          } while (local_68 != (long *******)0x0);
        }
LAB_0107250c:
        plVar10[2] = (long)ppppppplVar8;
      }
    }
    param_1[2] = 0;
    param_1[3] = 0;
    *(ushort *)((long)param_1 + 0x32) = *(ushort *)((long)param_1 + 0x32) | 1;
  }
  *(int *)((long)param_1 + 0x34) = param_2;
  lVar3 = param_1[5];
joined_r0x01072528:
  do {
    if (lVar3 == 0) {
      return 0;
    }
    for (plVar6 = *(long **)(lVar3 + 0x10); plVar6 != (long *)0x0; plVar6 = (long *)plVar6[1]) {
      while (param_3 <= *plVar6) {
        if (*plVar6 <= param_3) {
          return 1;
        }
        plVar6 = (long *)plVar6[2];
        if (plVar6 == (long *)0x0) goto LAB_01072534;
      }
    }
LAB_01072534:
    lVar3 = *(long *)(lVar3 + 8);
  } while( true );
}

