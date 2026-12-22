
undefined8 vdbePmaReaderSeek(long param_1,long *param_2,undefined8 *param_3,long param_4)

{
  int iVar1;
  undefined8 uVar2;
  long lVar3;
  long lVar4;
  
  if ((DAT_004d92f0 != (code *)0x0) && (iVar1 = (*DAT_004d92f0)(0xc9), iVar1 != 0)) {
    return 0x10a;
  }
  if (param_2[8] != 0) {
    (**(code **)(*(long *)param_2[3] + 0x90))((long *)param_2[3],0);
    param_2[8] = 0;
  }
  lVar4 = *(long *)(param_1 + 0x10);
  lVar3 = param_3[1];
  *param_2 = param_4;
  param_3 = (undefined8 *)*param_3;
  lVar4 = *(long *)(lVar4 + 0x20);
  param_2[1] = lVar3;
  param_2[3] = (long)param_3;
  if (((*(int *)(lVar4 + 0xb8) < lVar3) || (*(int *)*param_3 < 3)) ||
     (uVar2 = (**(code **)((int *)*param_3 + 0x22))(param_3,0,lVar3,param_2 + 8), (int)uVar2 == 0))
  {
    if (param_2[8] == 0) {
      lVar4 = *param_2;
      iVar1 = *(int *)(*(long *)(param_1 + 0x10) + 0xc);
      if (param_2[6] == 0) {
        lVar3 = sqlite3Malloc((long)iVar1);
        *(int *)(param_2 + 7) = iVar1;
        param_2[6] = lVar3;
        if (lVar3 == 0) {
          return 7;
        }
      }
      lVar4 = lVar4 % (long)iVar1;
      if (lVar4 != 0) {
        iVar1 = iVar1 - (int)lVar4;
        if (param_2[1] < (long)iVar1 + *param_2) {
          iVar1 = (int)param_2[1] - (int)*param_2;
        }
                    /* WARNING: Could not recover jumptable at 0x0040ad32. Too many branches */
                    /* WARNING: Treating indirect jump as call */
        uVar2 = (**(code **)(*(long *)param_2[3] + 0x10))
                          ((long *)param_2[3],param_2[6] + lVar4,iVar1);
        return uVar2;
      }
    }
    uVar2 = 0;
  }
  return uVar2;
}

