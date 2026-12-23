
undefined8 sqlite3Close(long param_1,int param_2)

{
  char cVar1;
  undefined8 uVar2;
  long *plVar3;
  ulong uVar4;
  long *plVar5;
  undefined8 *puVar6;
  long lVar7;
  ulong uVar8;
  undefined8 *puVar9;
  long lVar10;
  long *plVar11;
  
  uVar2 = 0;
  if (param_1 != 0) {
    cVar1 = *(char *)(param_1 + 0x6d);
    if (((cVar1 == 'm') || (cVar1 == 'v')) || (cVar1 == -0x46)) {
      if ((*(byte *)(param_1 + 0x6a) >> 3 & 1) != 0) {
        (**(code **)(param_1 + 0xf0))(8,*(undefined8 *)(param_1 + 0xf8),param_1,0);
      }
      uVar4 = (ulong)*(uint *)(param_1 + 0x28);
      if (0 < (int)*(uint *)(param_1 + 0x28)) {
        puVar6 = (undefined8 *)(*(long *)(param_1 + 0x20) + 8);
        uVar8 = uVar4;
        do {
          puVar9 = (undefined8 *)*puVar6;
          if (puVar9 != (undefined8 *)0x0) {
            *(undefined8 *)(puVar9[1] + 8) = *puVar9;
          }
          uVar8 = uVar8 - 1;
          puVar6 = puVar6 + 4;
        } while (uVar8 != 0);
        lVar10 = 0;
        do {
          lVar7 = *(long *)(*(long *)(param_1 + 0x20) + lVar10 * 0x20 + 0x18);
          if ((lVar7 != 0) && (plVar11 = *(long **)(lVar7 + 0x10), plVar11 != (long *)0x0)) {
            do {
              if (*(char *)(plVar11[2] + 0x3f) == '\x01') {
                plVar5 = (long *)(plVar11[2] + 0x50);
                plVar3 = (long *)*plVar5;
                if (plVar3 != (long *)0x0) {
                  if (*plVar3 != param_1) {
                    do {
                      plVar5 = plVar3;
                      plVar3 = (long *)plVar5[5];
                      if (plVar3 == (long *)0x0) goto LAB_01045c64;
                    } while (*plVar3 != param_1);
                    plVar5 = plVar5 + 5;
                  }
                  *plVar5 = plVar3[5];
                  sqlite3VtabUnlock();
                }
              }
LAB_01045c64:
              plVar11 = (long *)*plVar11;
            } while (plVar11 != (long *)0x0);
            uVar4 = (ulong)*(uint *)(param_1 + 0x28);
          }
          lVar10 = lVar10 + 1;
        } while (lVar10 < (int)uVar4);
      }
      for (plVar11 = *(long **)(param_1 + 0x220); plVar11 != (long *)0x0; plVar11 = (long *)*plVar11
          ) {
        if (*(long *)(plVar11[2] + 0x28) != 0) {
          plVar5 = (long *)(*(long *)(plVar11[2] + 0x28) + 0x50);
          plVar3 = (long *)*plVar5;
          if (plVar3 != (long *)0x0) {
            if (*plVar3 != param_1) {
              do {
                plVar5 = plVar3;
                plVar3 = (long *)plVar5[5];
                if (plVar3 == (long *)0x0) goto LAB_01045d28;
              } while (*plVar3 != param_1);
              plVar5 = plVar5 + 5;
            }
            *plVar5 = plVar3[5];
            sqlite3VtabUnlock();
          }
        }
LAB_01045d28:
      }
      lVar10 = *(long *)(param_1 + 0x240);
      if (lVar10 != 0) {
        lVar7 = *(long *)(param_1 + 8);
        *(undefined8 *)(param_1 + 0x240) = 0;
        for (; lVar7 != 0; lVar7 = *(long *)(lVar7 + 0x10)) {
          *(ushort *)(lVar7 + 0xce) = *(ushort *)(lVar7 + 0xce) & 0xfffc | 1;
        }
        do {
          lVar10 = *(long *)(lVar10 + 0x28);
          sqlite3VtabUnlock();
        } while (lVar10 != 0);
      }
      callFinaliser(param_1,0x88);
      if (param_2 == 0) {
        if (*(long *)(param_1 + 8) != 0) {
LAB_01045d74:
          sqlite3ErrorWithMsg(param_1,5,
                              "unable to close due to unfinalized statements or unfinished backups")
          ;
          return 5;
        }
        uVar4 = (ulong)*(uint *)(param_1 + 0x28);
        if (0 < (int)*(uint *)(param_1 + 0x28)) {
          plVar11 = (long *)(*(long *)(param_1 + 0x20) + 8);
          do {
            if ((*plVar11 != 0) && (*(int *)(*plVar11 + 0x18) != 0)) goto LAB_01045d74;
            uVar4 = uVar4 - 1;
            plVar11 = plVar11 + 4;
          } while (uVar4 != 0);
        }
      }
      *(undefined1 *)(param_1 + 0x6d) = 0xa7;
      sqlite3LeaveMutexAndCloseZombie(param_1);
      uVar2 = 0;
    }
    else {
      sqlite3_log(0x15,"API call with %s database connection pointer","invalid");
      sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x28f53,&DAT_01004379);
      uVar2 = 0x15;
    }
  }
  return uVar2;
}

