
int * sqlite3SrcListAppendFromTerm
                (undefined8 *param_1,long param_2,long *param_3,long *param_4,undefined8 *param_5,
                long param_6,long param_7,long param_8)

{
  long lVar1;
  long lVar2;
  long lVar3;
  int *piVar4;
  undefined8 uVar5;
  long *plVar6;
  long lVar7;
  
  uVar5 = *param_1;
  if (param_2 == 0) {
    if (param_7 == 0 && param_8 == 0) {
      piVar4 = (int *)sqlite3SrcListAppend(param_1,0);
      if (piVar4 != (int *)0x0) goto LAB_00434bca;
      goto LAB_00434c70;
    }
    if (param_7 != 0) {
      sqlite3ErrorMsg(param_1,"a JOIN clause is required before %s","ON");
      goto LAB_00434d5d;
    }
    sqlite3ErrorMsg(param_1,"a JOIN clause is required before %s","USING");
  }
  else {
    piVar4 = (int *)sqlite3SrcListAppend();
    if (piVar4 != (int *)0x0) {
LAB_00434bca:
      lVar7 = (long)(*piVar4 + -1);
      if ((1 < *(byte *)((long)param_1 + 0x10c)) &&
         (lVar1 = *(long *)(piVar4 + lVar7 * 0x1c + 6), lVar1 != 0)) {
        if (param_4 == (long *)0x0) {
          param_4 = param_3;
        }
        else if (*param_4 == 0) {
          param_4 = param_3;
        }
        if ((*(byte *)((long)param_1 + 0x10c) != 3) &&
           (plVar6 = (long *)sqlite3DbMallocZero(*param_1,0x20), plVar6 != (long *)0x0)) {
          lVar2 = *param_4;
          lVar3 = param_4[1];
          *plVar6 = lVar1;
          lVar1 = param_1[0x31];
          plVar6[1] = lVar2;
          plVar6[2] = lVar3;
          plVar6[3] = lVar1;
          param_1[0x31] = plVar6;
        }
      }
      if (*(int *)(param_5 + 1) != 0) {
        uVar5 = sqlite3DbStrNDup(uVar5,*param_5);
        sqlite3Dequote();
        *(undefined8 *)(piVar4 + lVar7 * 0x1c + 8) = uVar5;
      }
      *(long *)(piVar4 + lVar7 * 0x1c + 0xc) = param_6;
      *(long *)(piVar4 + lVar7 * 0x1c + 0x14) = param_7;
      *(long *)(piVar4 + lVar7 * 0x1c + 0x16) = param_8;
      return piVar4;
    }
    if (param_7 != 0) {
LAB_00434d5d:
      sqlite3ExprDeleteNN(uVar5,param_7);
    }
  }
  if (param_8 != 0) {
    sqlite3IdListDelete_part_0(uVar5,param_8);
  }
LAB_00434c70:
  if (param_6 != 0) {
    clearSelect(uVar5,param_6,1);
  }
  return (int *)0x0;
}

