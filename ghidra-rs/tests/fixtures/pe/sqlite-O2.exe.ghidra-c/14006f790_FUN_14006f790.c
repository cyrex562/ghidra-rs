
undefined1 (*) [16]
FUN_14006f790(longlong *param_1,undefined8 *param_2,int *param_3,int *param_4,char *param_5,
             undefined1 param_6,longlong param_7,int param_8)

{
  longlong lVar1;
  undefined1 (*pauVar2) [16];
  undefined8 *puVar3;
  char *pcVar4;
  int *piVar5;
  
  lVar1 = *param_1;
  pauVar2 = FUN_1400c0890(param_1,0x80,param_2,param_7,param_8);
  if (pauVar2 != (undefined1 (*) [16])0x0) {
    if (*(byte *)((longlong)param_1 + 0x10c) < 2) {
      puVar3 = FUN_14007f0d0(lVar1,param_4,1);
      *(undefined8 **)pauVar2[3] = puVar3;
      if (param_5 == (char *)0x0) {
        pcVar4 = (char *)0x0;
      }
      else {
        pcVar4 = FUN_14007fd20(lVar1,param_5,1,(undefined8 *)0x0);
      }
      *(char **)(pauVar2[2] + 8) = pcVar4;
      piVar5 = FUN_14007f310(lVar1,param_3,1);
    }
    else {
      *(int **)pauVar2[3] = param_4;
      *(char **)(pauVar2[2] + 8) = param_5;
      param_5 = (char *)0x0;
      param_4 = (int *)0x0;
      piVar5 = param_3;
      param_3 = (int *)0x0;
    }
    *(int **)pauVar2[2] = piVar5;
    (*pauVar2)[1] = param_6;
  }
  if (param_4 != (int *)0x0) {
    FUN_140055d40(lVar1,param_4);
  }
  if (param_5 != (char *)0x0) {
    FUN_14004fd70(lVar1,param_5);
  }
  FUN_1400504b0(lVar1,param_3);
  return pauVar2;
}

