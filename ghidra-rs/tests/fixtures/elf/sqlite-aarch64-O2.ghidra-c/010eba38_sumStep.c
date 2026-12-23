
void sumStep(long param_1,undefined8 param_2,long *param_3)

{
  ushort uVar1;
  int iVar2;
  double *pdVar3;
  double *pdVar4;
  double dVar5;
  double dVar6;
  
  if ((*(ushort *)(*(long *)(param_1 + 0x10) + 8) >> 0xd & 1) == 0) {
    pdVar3 = (double *)createAggContext(param_1,0x20);
  }
  else {
    pdVar3 = *(double **)(*(long *)(param_1 + 0x10) + 0x10);
  }
  iVar2 = sqlite3_value_numeric_type(*param_3);
  if (pdVar3 == (double *)0x0) {
    return;
  }
  if (iVar2 == 5) {
    return;
  }
  pdVar4 = (double *)*param_3;
  uVar1 = *(ushort *)(pdVar4 + 1);
  pdVar3[2] = (double)((long)pdVar3[2] + 1);
  if (iVar2 != 1) {
    if ((uVar1 >> 3 & 1) == 0) {
      if ((uVar1 & 0x24) == 0) {
        if ((uVar1 & 0x12) == 0) {
          dVar5 = 0.0;
        }
        else {
          dVar5 = (double)memRealValue();
        }
      }
      else {
        dVar5 = (double)(long)*pdVar4;
      }
    }
    else {
      dVar5 = *pdVar4;
    }
    *(undefined1 *)((long)pdVar3 + 0x19) = 1;
    *pdVar3 = dVar5 + *pdVar3;
    return;
  }
  if ((uVar1 & 0x24) == 0) {
    if ((uVar1 >> 3 & 1) == 0) {
      if (((uVar1 & 0x12) == 0) || (pdVar4[2] == 0.0)) {
        dVar5 = 0.0;
      }
      else {
        dVar5 = (double)memIntValue();
      }
    }
    else {
      dVar5 = (double)doubleToInt64(*pdVar4);
    }
  }
  else {
    dVar5 = *pdVar4;
  }
  *pdVar3 = *pdVar3 + (double)(long)dVar5;
  if (*(char *)(pdVar3 + 3) != '\0' || *(char *)((long)pdVar3 + 0x19) != '\0') {
    return;
  }
  dVar6 = pdVar3[1];
  if ((long)dVar5 < 0) {
    if ((-1 < (long)dVar6) || (-0x7fffffffffffffff - (long)dVar6 <= (long)((long)dVar5 + 1U)))
    goto LAB_010ebb8c;
  }
  else if (((long)dVar6 < 1) || ((ulong)dVar5 <= ((ulong)dVar6 ^ 0x7fffffffffffffff))) {
LAB_010ebb8c:
    pdVar3[1] = (double)((long)dVar6 + (long)dVar5);
    return;
  }
  *(undefined2 *)(pdVar3 + 3) = 0x101;
  return;
}

