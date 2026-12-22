
undefined8
termCanDriveIndex_isra_0(long *param_1,long param_2,uint param_3,int param_4,ulong param_5)

{
  undefined8 uVar1;
  
  if ((((*(int *)((long)param_1 + 0x1c) == param_4) &&
       ((*(ushort *)((long)param_1 + 0x14) & 0x82) != 0)) &&
      (((param_3 & 8) == 0 ||
       (((*(byte *)(*param_1 + 4) & 1) != 0 || ((*(ushort *)((long)param_1 + 0x14) & 0x80) == 0)))))
      ) && (((param_5 & param_1[5]) == 0 && (-1 < (int)param_1[4])))) {
    uVar1 = sqlite3IndexAffinityOk
                      (*param_1,(int)*(char *)((long)(int)param_1[4] * 0x10 + *(long *)(param_2 + 8)
                                              + 9));
    return uVar1;
  }
  return 0;
}

