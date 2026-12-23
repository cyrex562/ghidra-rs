
int * sqlite3ExprListAppendVector(long *param_1,int *param_2,long *param_3,char *param_4)

{
  char cVar1;
  byte bVar2;
  long lVar3;
  int iVar4;
  int iVar5;
  char *pcVar6;
  undefined8 uVar7;
  long lVar8;
  ulong uVar9;
  int iVar10;
  long lVar11;
  long *local_90;
  code *pcStack_88;
  code *local_80;
  undefined8 uStack_78;
  undefined8 local_70;
  undefined8 uStack_68;
  
  lVar8 = *param_1;
  if (param_2 == (int *)0x0) {
    iVar10 = 0;
    if (param_3 != (long *)0x0) goto LAB_010928b4;
LAB_010929a8:
    if (param_4 == (char *)0x0) goto LAB_01092a50;
  }
  else {
    iVar10 = *param_2;
    if (param_3 == (long *)0x0) goto LAB_010929a8;
LAB_010928b4:
    if (param_4 == (char *)0x0) goto LAB_010929a8;
    cVar1 = *param_4;
    iVar4 = (int)param_3[1];
    if (cVar1 == -0x77) {
LAB_010928fc:
      if (0 < iVar4) {
        lVar11 = 0;
        uVar9 = 0;
        do {
          lVar3 = sqlite3ExprForVectorField(param_1,param_4,uVar9 & 0xffffffff);
          if (lVar3 != 0) {
            if (param_2 == (int *)0x0) {
              param_2 = (int *)sqlite3ExprListAppendNew(*param_1,lVar3);
LAB_0109299c:
              if (param_2 == (int *)0x0) goto LAB_01092940;
            }
            else {
              iVar4 = *param_2;
              if (param_2[1] <= iVar4) {
                param_2 = (int *)sqlite3ExprListAppendGrow(*param_1,param_2);
                goto LAB_0109299c;
              }
              *param_2 = iVar4 + 1;
              (param_2 + (long)iVar4 * 6 + 4)[0] = 0;
              (param_2 + (long)iVar4 * 6 + 4)[1] = 0;
              (param_2 + (long)iVar4 * 6 + 6)[0] = 0;
              (param_2 + (long)iVar4 * 6 + 6)[1] = 0;
              *(long *)(param_2 + (long)iVar4 * 6 + 2) = lVar3;
            }
            iVar4 = *param_2;
            uVar7 = *(undefined8 *)(*param_3 + lVar11);
            *(undefined8 *)(*param_3 + lVar11) = 0;
            *(undefined8 *)(param_2 + (long)iVar4 * 6 + -2) = uVar7;
          }
LAB_01092940:
          iVar4 = (int)param_3[1];
          uVar9 = uVar9 + 1;
          lVar11 = lVar11 + 0x10;
        } while ((long)uVar9 < (long)iVar4);
      }
      if (((*(char *)(lVar8 + 99) == '\0') && (*param_4 == -0x77)) && (param_2 != (int *)0x0)) {
        lVar11 = *(long *)(param_2 + (long)iVar10 * 6 + 2);
        *(char **)(lVar11 + 0x18) = param_4;
        *(int *)(lVar11 + 0x2c) = iVar4;
        goto LAB_01092a50;
      }
    }
    else {
      if (cVar1 == -0x51) {
        cVar1 = param_4[2];
      }
      pcVar6 = param_4;
      if (cVar1 == -0x50) {
LAB_010928ec:
        iVar5 = **(int **)(pcVar6 + 0x20);
        if (iVar4 == iVar5) goto LAB_010928fc;
      }
      else {
        if (cVar1 == -0x77) {
          pcVar6 = *(char **)(param_4 + 0x20);
          goto LAB_010928ec;
        }
        iVar5 = 1;
        if (iVar4 == 1) goto LAB_010928fc;
      }
      sqlite3ErrorMsg(param_1,"%d columns assigned %d values",iVar4,iVar5);
    }
  }
  bVar2 = *(byte *)((long)param_1 + 0x10c);
  if (1 < bVar2) {
    pcStack_88 = renameUnmapExprCb;
    local_80 = renameUnmapSelectCb;
    uStack_78 = 0;
    local_70 = 0;
    uStack_68 = 0;
    *(undefined1 *)((long)param_1 + 0x10c) = 3;
    local_90 = param_1;
    walkExpr(&local_90,param_4);
    *(byte *)((long)param_1 + 0x10c) = bVar2;
  }
  sqlite3ExprDeleteNN(*param_1,param_4);
LAB_01092a50:
  sqlite3IdListDelete(lVar8,param_3);
  return param_2;
}

