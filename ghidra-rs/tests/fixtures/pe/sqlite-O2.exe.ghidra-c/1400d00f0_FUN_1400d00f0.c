
undefined8 * FUN_1400d00f0(longlong *param_1,uint param_2,int param_3)

{
  longlong lVar1;
  longlong lVar2;
  undefined8 *puVar3;
  
  for (puVar3 = *(undefined8 **)
                 (param_1[8] +
                 ((ulonglong)param_2 % (ulonglong)*(uint *)((longlong)param_1 + 0x3c)) * 8);
      puVar3 != (undefined8 *)0x0; puVar3 = (undefined8 *)puVar3[3]) {
    if (*(uint *)(puVar3 + 2) == param_2) {
      lVar1 = puVar3[5];
      if (lVar1 != 0) {
        lVar2 = puVar3[6];
        *(longlong *)(lVar2 + 0x28) = lVar1;
        *(longlong *)(lVar1 + 0x30) = lVar2;
        puVar3[5] = 0;
        *(int *)(puVar3[4] + 0x34) = *(int *)(puVar3[4] + 0x34) + -1;
      }
      return puVar3;
    }
  }
  if (param_3 == 0) {
    return (undefined8 *)0x0;
  }
  puVar3 = FUN_1400d07a0(param_1,param_2,param_3);
  return puVar3;
}

