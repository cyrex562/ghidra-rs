
long sqlite3LocateTable(long *param_1,ulong param_2,byte *param_3,long param_4)

{
  int *piVar1;
  long lVar2;
  long lVar3;
  long lVar4;
  int iVar5;
  long lVar6;
  long *plVar7;
  long lVar8;
  undefined8 uVar9;
  long *plVar10;
  byte *pbVar11;
  char *pcVar12;
  byte *pbVar13;
  long in_FS_OFFSET;
  long local_48;
  long local_40;
  
  lVar2 = *param_1;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (((*(byte *)(lVar2 + 0x2c) & 0x10) != 0) || (iVar5 = sqlite3ReadSchema(), iVar5 == 0)) {
    lVar6 = sqlite3FindTable(lVar2,param_3,param_4);
    if (lVar6 == 0) {
      if ((*(char *)((long)param_1 + 0x25) == '\0') && (*(char *)(lVar2 + 0xc5) == '\0')) {
        lVar6 = findElementWithHash(lVar2 + 0x218,param_3,0);
        plVar10 = *(long **)(lVar6 + 0x10);
        if (plVar10 == (long *)0x0) {
          if (param_3 != (byte *)0x0) {
            pbVar11 = &DAT_004b802d;
            pbVar13 = param_3;
            do {
              if ((*pbVar13 == 0) ||
                 (sqlite3UpperToLower[*pbVar13] != sqlite3UpperToLower[*pbVar11])) {
                if (sqlite3UpperToLower[*pbVar13] != sqlite3UpperToLower[*pbVar11])
                goto LAB_00492306;
                break;
              }
              pbVar13 = pbVar13 + 1;
              pbVar11 = pbVar11 + 1;
            } while (pbVar13 != param_3 + 7);
            lVar6 = pragmaLocate(param_3 + 7);
            if (((lVar6 != 0) && ((*(byte *)(lVar6 + 9) & 0x30) != 0)) &&
               (plVar10 = (long *)sqlite3VtabCreateModule(lVar2,param_3,pragmaVtabModule,lVar6,0),
               plVar10 != (long *)0x0)) goto LAB_00492377;
          }
        }
        else {
LAB_00492377:
          lVar6 = plVar10[5];
          lVar2 = *plVar10;
          local_48 = 0;
          if (lVar6 != 0) goto LAB_004922ca;
          if ((*(long *)(lVar2 + 8) == 0) || (*(long *)(lVar2 + 8) == *(long *)(lVar2 + 0x10))) {
            lVar3 = *param_1;
            plVar7 = (long *)sqlite3DbMallocZero(lVar3,0x68);
            if (plVar7 != (long *)0x0) {
              lVar8 = sqlite3DbStrDup(lVar3,plVar10[1]);
              *plVar7 = lVar8;
              if (lVar8 != 0) {
                plVar10[5] = (long)plVar7;
                *(undefined1 *)((long)plVar7 + 0x3f) = 1;
                lVar4 = *(long *)(lVar3 + 0x20);
                *(undefined4 *)((long)plVar7 + 0x2c) = 1;
                lVar4 = *(long *)(lVar4 + 0x18);
                *(uint *)(plVar7 + 6) = *(uint *)(plVar7 + 6) | 0x8000;
                plVar7[0xc] = lVar4;
                *(undefined2 *)((long)plVar7 + 0x34) = 0xffff;
                uVar9 = sqlite3DbStrDup(lVar3,lVar8);
                addModuleArgument(param_1,plVar7,uVar9);
                addModuleArgument(param_1,plVar7,0);
                uVar9 = sqlite3DbStrDup(lVar3,*plVar7);
                addModuleArgument(param_1,plVar7,uVar9);
                iVar5 = vtabCallConstructor(lVar3,plVar7,plVar10,*(undefined8 *)(lVar2 + 0x10),
                                            &local_48);
                lVar2 = local_48;
                if (iVar5 == 0) {
                  lVar6 = plVar10[5];
                  goto LAB_004922ca;
                }
                sqlite3ErrorMsg(param_1,&DAT_004b7643,local_48);
                if (lVar2 == 0) {
                  lVar2 = plVar10[5];
                }
                else {
                  sqlite3DbFreeNN(lVar3,lVar2);
                  lVar2 = plVar10[5];
                }
                if (lVar2 == 0) goto LAB_004922ca;
                *(uint *)(lVar2 + 0x30) = *(uint *)(lVar2 + 0x30) | 0x4000;
                if (*(long *)(lVar3 + 0x2f8) == 0) {
                  piVar1 = (int *)(lVar2 + 0x2c);
                  *piVar1 = *piVar1 + -1;
                  if (*piVar1 == 0) goto LAB_004925cd;
                }
                else {
LAB_004925cd:
                  deleteTable(lVar3);
                }
                plVar10[5] = 0;
                goto LAB_004922ca;
              }
              sqlite3DbFreeNN(lVar3,plVar7);
            }
          }
        }
      }
LAB_00492306:
      if ((param_2 & 2) != 0) goto LAB_00492346;
      *(undefined1 *)((long)param_1 + 0x1d) = 1;
    }
    else if ((*(char *)(lVar6 + 0x3f) != '\x01') || (*(char *)((long)param_1 + 0x25) == '\0'))
    goto LAB_004922ca;
    pcVar12 = "no such table";
    if ((param_2 & 1) != 0) {
      pcVar12 = "no such view";
    }
    if (param_4 == 0) {
      sqlite3ErrorMsg(param_1,"%s: %s",pcVar12,param_3);
    }
    else {
      sqlite3ErrorMsg(param_1,"%s: %s.%s",pcVar12,param_4,param_3);
    }
  }
LAB_00492346:
  lVar6 = 0;
LAB_004922ca:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return lVar6;
}

