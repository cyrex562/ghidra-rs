
undefined1 (*) [16]
FUN_14006f9c0(longlong *param_1,undefined8 *param_2,char *param_3,longlong param_4,int param_5)

{
  longlong lVar1;
  undefined1 (*pauVar2) [16];
  char *pcVar3;
  
  lVar1 = *param_1;
  pauVar2 = FUN_1400c0890(param_1,0x7f,param_2,param_4,param_5);
  if (pauVar2 != (undefined1 (*) [16])0x0) {
    if (*(byte *)((longlong)param_1 + 0x10c) < 2) {
      if (param_3 == (char *)0x0) {
        pcVar3 = (char *)0x0;
      }
      else {
        pcVar3 = FUN_14007fd20(lVar1,param_3,1,(undefined8 *)0x0);
      }
    }
    else {
      pcVar3 = param_3;
      param_3 = (char *)0x0;
    }
    *(char **)(pauVar2[2] + 8) = pcVar3;
    (*pauVar2)[1] = 0xb;
  }
  if (param_3 != (char *)0x0) {
    FUN_14004fd70(lVar1,param_3);
  }
  return pauVar2;
}

