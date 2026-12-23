
uint FUN_140052130(double *param_1,double *param_2,double *param_3)

{
  uint uVar1;
  uint uVar2;
  double *pdVar3;
  double *pdVar4;
  longlong *plVar5;
  double *local_30;
  
  pdVar4 = (double *)0xffffffff;
  plVar5 = (longlong *)0x80;
  uVar1 = FUN_140013f30((longlong *)param_1,(longlong *)param_3,0xffffffff,0x80,0,&local_30,
                        (longlong *)0x0);
  if (uVar1 == 0) {
LAB_1400521a0:
    do {
      do {
        uVar2 = FUN_140008ab0(local_30,param_3,(double)pdVar4,plVar5);
        pdVar3 = pdVar4;
        if (uVar2 != 100) goto LAB_1400521e5;
        param_3 = (double *)0x0;
        pdVar3 = (double *)FUN_14000e880(local_30);
      } while (pdVar3 == (double *)0x0);
      if (*(char *)pdVar3 == 'I') {
        if ((*(char *)((longlong)pdVar3 + 1) != 'N') || (*(char *)((longlong)pdVar3 + 2) != 'S'))
        goto LAB_1400521a0;
      }
      else if ((*(char *)pdVar3 != 'C') ||
              ((*(char *)((longlong)pdVar3 + 1) != 'R' || (*(char *)((longlong)pdVar3 + 2) != 'E')))
              ) goto LAB_1400521a0;
      param_3 = param_2;
      uVar2 = FUN_140052130(param_1,param_2,pdVar3);
      pdVar4 = pdVar3;
    } while (uVar2 == 0);
LAB_1400521e5:
    uVar1 = 0;
    if (uVar2 != 0x65) {
      uVar1 = uVar2;
    }
    if (uVar1 != 0) {
      pdVar3 = (double *)FUN_140013c40((longlong)param_1,param_3,pdVar3,plVar5);
      FUN_14004ddd0((ulonglong *)param_2,(longlong)param_1,pdVar3);
      param_3 = param_1;
    }
    FUN_140009ec0((longlong *)local_30,(longlong *)param_3,(double)pdVar3,plVar5);
  }
  return uVar1;
}

