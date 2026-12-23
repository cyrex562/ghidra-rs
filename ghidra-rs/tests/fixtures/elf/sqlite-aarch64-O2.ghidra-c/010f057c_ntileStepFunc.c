
void ntileStepFunc(undefined8 *param_1,undefined8 param_2,long *param_3)

{
  ushort uVar1;
  long *plVar2;
  long lVar3;
  
  if ((*(ushort *)(param_1[2] + 8) >> 0xd & 1) == 0) {
    plVar2 = (long *)createAggContext(param_1,0x18);
  }
  else {
    plVar2 = *(long **)(param_1[2] + 0x10);
  }
  if (plVar2 == (long *)0x0) {
    return;
  }
  if (*plVar2 != 0) goto LAB_010f065c;
  param_3 = (long *)*param_3;
  uVar1 = *(ushort *)(param_3 + 1);
  if ((uVar1 & 0x24) == 0) {
    if ((uVar1 >> 3 & 1) != 0) {
      lVar3 = doubleToInt64(*param_3);
      goto LAB_010f0618;
    }
    if (((uVar1 & 0x12) != 0) && (param_3[2] != 0)) {
      lVar3 = memIntValue(param_3);
      goto LAB_010f0618;
    }
    plVar2[1] = 0;
  }
  else {
    lVar3 = *param_3;
LAB_010f0618:
    plVar2[1] = lVar3;
    if (0 < lVar3) goto LAB_010f065c;
  }
  *(undefined4 *)((long)param_1 + 0x24) = 1;
  sqlite3VdbeMemSetStr
            (*param_1,"argument of ntile must be a positive integer",0xffffffffffffffff,1,
             0xffffffffffffffff);
LAB_010f065c:
  *plVar2 = *plVar2 + 1;
  return;
}

