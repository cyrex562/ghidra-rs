
longlong FUN_140068db0(longlong *param_1,int *param_2,undefined8 *param_3,int param_4)

{
  longlong lVar1;
  longlong lVar2;
  
  lVar1 = *param_1;
  lVar2 = FUN_140062560(lVar1,0xab,param_3,1);
  if (lVar2 == 0) {
    if (param_2 != (int *)0x0) {
      FUN_140055d40(lVar1,param_2);
    }
  }
  else {
    if (((param_2 != (int *)0x0) && (*(int *)(*param_1 + 0xa0) < *param_2)) &&
       (*(char *)((longlong)param_1 + 0x1e) == '\0')) {
      FUN_1400117e0(param_1);
    }
    *(int **)(lVar2 + 0x20) = param_2;
    *(byte *)(lVar2 + 4) = *(byte *)(lVar2 + 4) | 4;
    if ((int)param_1[6] == 0) {
      FUN_1400bf660(lVar2);
      if (*(int *)(*param_1 + 0x94) < *(int *)(lVar2 + 0x28)) {
        FUN_1400117e0(param_1);
      }
    }
    if (param_4 == 1) {
      *(byte *)(lVar2 + 4) = *(byte *)(lVar2 + 4) | 2;
    }
  }
  return lVar2;
}

