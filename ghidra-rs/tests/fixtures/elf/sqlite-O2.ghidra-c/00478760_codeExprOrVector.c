
void codeExprOrVector(long param_1,char *param_2,int param_3,int param_4)

{
  undefined8 uVar1;
  char cVar2;
  int iVar3;
  undefined4 uVar4;
  undefined8 *puVar5;
  
  if (param_2 == (char *)0x0) goto LAB_00478774;
  cVar2 = *param_2;
  if (cVar2 == -0x51) {
    cVar2 = param_2[2];
    if (cVar2 == -0x50) goto LAB_00478790;
LAB_00478770:
    if (cVar2 != -0x77) goto LAB_00478774;
    iVar3 = **(int **)(*(long *)(param_2 + 0x20) + 0x20);
  }
  else {
    if (cVar2 != -0x50) goto LAB_00478770;
LAB_00478790:
    iVar3 = **(int **)(param_2 + 0x20);
  }
  if (1 < iVar3) {
    if ((param_2[5] & 8U) != 0) {
      uVar1 = *(undefined8 *)(param_1 + 0x10);
      uVar4 = sqlite3CodeSubselect();
      sqlite3VdbeAddOp3(uVar1,0x4e,uVar4,param_3,param_4 + -1);
      return;
    }
    if (param_4 != 0) {
      param_4 = param_4 + param_3;
      puVar5 = (undefined8 *)(*(long *)(param_2 + 0x20) + 8);
      do {
        if (*(long *)(param_1 + 0x10) != 0) {
          sqlite3ExprCode_part_0(param_1,*puVar5,param_3);
        }
        param_3 = param_3 + 1;
        puVar5 = puVar5 + 3;
      } while (param_3 != param_4);
    }
    return;
  }
LAB_00478774:
  if (*(long *)(param_1 + 0x10) == 0) {
    return;
  }
  sqlite3ExprCode_part_0();
  return;
}

