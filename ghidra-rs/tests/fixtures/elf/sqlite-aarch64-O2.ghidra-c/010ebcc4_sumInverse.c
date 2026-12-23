
void sumInverse(long param_1,undefined8 param_2,long *param_3)

{
  ushort uVar1;
  int iVar2;
  double *pdVar3;
  double *pdVar4;
  long lVar5;
  double dVar6;
  double dVar7;
  
  if ((*(ushort *)(*(long *)(param_1 + 0x10) + 8) >> 0xd & 1) == 0) {
    pdVar3 = (double *)createAggContext(param_1,0x20);
  }
  else {
    pdVar3 = *(double **)(*(long *)(param_1 + 0x10) + 0x10);
  }
  iVar2 = sqlite3_value_numeric_type(*param_3);
  if ((pdVar3 != (double *)0x0) && (iVar2 != 5)) {
    pdVar3[2] = (double)((long)pdVar3[2] + -1);
    if ((iVar2 == 1) && (*(char *)((long)pdVar3 + 0x19) == '\0')) {
      param_3 = (long *)*param_3;
      uVar1 = *(ushort *)(param_3 + 1);
      if ((uVar1 & 0x24) == 0) {
        if ((uVar1 >> 3 & 1) == 0) {
          if (((uVar1 & 0x12) == 0) || (param_3[2] == 0)) {
            lVar5 = 0;
          }
          else {
            lVar5 = memIntValue();
          }
        }
        else {
          lVar5 = doubleToInt64(*param_3);
        }
      }
      else {
        lVar5 = *param_3;
      }
      dVar6 = (double)lVar5;
      dVar7 = *pdVar3;
      pdVar3[1] = (double)((long)pdVar3[1] - lVar5);
    }
    else {
      pdVar4 = (double *)*param_3;
      uVar1 = *(ushort *)(pdVar4 + 1);
      if ((uVar1 >> 3 & 1) == 0) {
        if ((uVar1 & 0x24) == 0) {
          if ((uVar1 & 0x12) == 0) {
            dVar6 = 0.0;
          }
          else {
            dVar6 = (double)memRealValue();
          }
        }
        else {
          dVar6 = (double)(long)*pdVar4;
        }
      }
      else {
        dVar6 = *pdVar4;
      }
      dVar7 = *pdVar3;
    }
    *pdVar3 = dVar7 - dVar6;
  }
  return;
}

