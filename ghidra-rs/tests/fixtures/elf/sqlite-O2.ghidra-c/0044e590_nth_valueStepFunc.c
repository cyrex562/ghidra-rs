
void nth_valueStepFunc(undefined8 *param_1,undefined8 param_2,undefined8 *param_3)

{
  ushort uVar1;
  double *pdVar2;
  long lVar3;
  char cVar4;
  long *plVar5;
  long lVar6;
  double dVar7;
  
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    plVar5 = (long *)createAggContext(param_1,0x10);
  }
  else {
    plVar5 = *(long **)(param_1[2] + 0x10);
  }
  if (plVar5 == (long *)0x0) {
    return;
  }
  pdVar2 = (double *)param_3[1];
  uVar1 = *(ushort *)(pdVar2 + 1);
  cVar4 = aType_70[uVar1 & 0x3f];
  if (cVar4 == '\x03') {
    applyNumericAffinity(pdVar2,0);
    uVar1 = *(ushort *)(pdVar2 + 1);
    cVar4 = aType_70[uVar1 & 0x3f];
    if (cVar4 != '\x01') goto LAB_0044e5e3;
LAB_0044e638:
    lVar6 = sqlite3VdbeIntValue();
  }
  else {
    if (cVar4 == '\x01') goto LAB_0044e638;
LAB_0044e5e3:
    if (cVar4 != '\x02') goto LAB_0044e603;
    if ((uVar1 & 8) == 0) {
      if ((uVar1 & 0x24) == 0) {
        if ((uVar1 & 0x12) == 0) goto LAB_0044e603;
        dVar7 = (double)memRealValue_isra_0(*(undefined1 *)((long)pdVar2 + 10),
                                            *(undefined4 *)((long)pdVar2 + 0xc),pdVar2[2]);
      }
      else {
        dVar7 = (double)(long)*pdVar2;
      }
    }
    else {
      dVar7 = *pdVar2;
    }
    lVar6 = (long)dVar7;
    if ((double)lVar6 != dVar7) goto LAB_0044e603;
  }
  if (0 < lVar6) {
    lVar3 = *plVar5;
    *plVar5 = lVar3 + 1;
    if (lVar3 + 1 == lVar6) {
      lVar6 = sqlite3_value_dup(*param_3);
      plVar5[1] = lVar6;
      if (lVar6 == 0) {
        sqlite3_result_error_nomem(param_1);
        return;
      }
    }
    return;
  }
LAB_0044e603:
  *(undefined4 *)((long)param_1 + 0x24) = 1;
  sqlite3VdbeMemSetStr
            (*param_1,"second argument to nth_value must be a positive integer",0xffffffffffffffff,1
             ,0xffffffffffffffff);
  return;
}

