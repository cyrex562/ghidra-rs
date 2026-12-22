
double sqlite3_column_double(long *param_1,uint param_2)

{
  long lVar1;
  undefined4 uVar2;
  double *pdVar3;
  double dVar4;
  
  if (param_1 == (long *)0x0) {
    return 0.0;
  }
  if ((param_1[0x15] == 0) || (*(ushort *)(param_1 + 0x19) <= param_2)) {
    lVar1 = *param_1;
    *(undefined4 *)(lVar1 + 0x50) = 0x19;
    sqlite3ErrorFinish(lVar1,0x19);
  }
  else {
    pdVar3 = (double *)(param_1[0x15] + (long)(int)param_2 * 0x38);
    dVar4 = pdVar3[1];
    if (((ulong)dVar4 & 8) != 0) {
      dVar4 = *pdVar3;
      goto LAB_00446884;
    }
    if (((ulong)dVar4 & 0x24) != 0) {
      dVar4 = (double)(long)*pdVar3;
      goto LAB_00446884;
    }
    if (((ulong)dVar4 & 0x12) != 0) {
      dVar4 = (double)memRealValue_isra_0(*(undefined1 *)((long)pdVar3 + 10),
                                          *(undefined4 *)((long)pdVar3 + 0xc),pdVar3[2]);
      goto LAB_00446884;
    }
  }
  dVar4 = 0.0;
LAB_00446884:
  if ((*(char *)(*param_1 + 99) == '\0') && ((int)param_1[7] == 0)) {
    *(undefined4 *)(param_1 + 7) = 0;
    return dVar4;
  }
  uVar2 = apiHandleError();
  *(undefined4 *)(param_1 + 7) = uVar2;
  return dVar4;
}

