
undefined8 checkColumnOverlap(long *param_1,int *param_2)

{
  long *plVar1;
  byte bVar2;
  long lVar3;
  long *plVar4;
  long *plVar5;
  
  if ((param_1 == (long *)0x0) || (param_2 == (int *)0x0)) {
    return 1;
  }
  if (*param_2 < 1) {
    return 0;
  }
  plVar5 = (long *)(param_2 + 4);
  plVar1 = plVar5 + (long)*param_2 * 3;
  if ((int)param_1[1] < 1) {
    do {
      if (plVar5 + 3 == plVar1) {
        return 0;
      }
      plVar5 = plVar5 + 6;
    } while (plVar5 != plVar1);
    return 0;
  }
LAB_0040dc26:
  plVar4 = (long *)*param_1;
LAB_0040dc30:
  lVar3 = 0;
  do {
    bVar2 = *(byte *)(*plVar4 + lVar3);
    if (bVar2 == *(byte *)(*plVar5 + lVar3)) {
      if (bVar2 == 0) {
        return 1;
      }
    }
    else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*(byte *)(*plVar5 + lVar3)]) break;
    lVar3 = lVar3 + 1;
  } while( true );
  plVar4 = plVar4 + 2;
  if ((long *)*param_1 + (long)(int)param_1[1] * 2 == plVar4) goto code_r0x0040dc79;
  goto LAB_0040dc30;
code_r0x0040dc79:
  plVar5 = plVar5 + 3;
  if (plVar5 == plVar1) {
    return 0;
  }
  goto LAB_0040dc26;
}

