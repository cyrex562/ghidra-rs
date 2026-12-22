
long pcache1Fetch(long param_1,uint param_2,int param_3)

{
  int *piVar1;
  long lVar2;
  long lVar3;
  long lVar4;
  
  for (lVar4 = *(long *)(*(long *)(param_1 + 0x40) +
                        ((ulong)param_2 % (ulong)*(uint *)(param_1 + 0x3c)) * 8); lVar4 != 0;
      lVar4 = *(long *)(lVar4 + 0x18)) {
    if (param_2 == *(uint *)(lVar4 + 0x10)) {
      lVar2 = *(long *)(lVar4 + 0x28);
      if (lVar2 == 0) {
        return lVar4;
      }
      lVar3 = *(long *)(lVar4 + 0x30);
      *(long *)(lVar3 + 0x28) = lVar2;
      *(long *)(lVar2 + 0x30) = lVar3;
      *(undefined8 *)(lVar4 + 0x28) = 0;
      piVar1 = (int *)(*(long *)(lVar4 + 0x20) + 0x34);
      *piVar1 = *piVar1 + -1;
      return lVar4;
    }
  }
  if (param_3 == 0) {
    return 0;
  }
  lVar4 = pcache1FetchStage2(param_1,param_2,param_3);
  return lVar4;
}

