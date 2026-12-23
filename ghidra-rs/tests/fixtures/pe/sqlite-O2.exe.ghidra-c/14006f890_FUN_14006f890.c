
undefined1 (*) [16]
FUN_14006f890(longlong *param_1,undefined8 *param_2,ulonglong *param_3,undefined8 *param_4,
             undefined1 param_5,undefined8 *param_6,longlong param_7,int param_8)

{
  longlong lVar1;
  int *piVar2;
  undefined1 (*pauVar3) [16];
  undefined8 *puVar4;
  longlong lVar5;
  
  lVar1 = *param_1;
  pauVar3 = FUN_1400c0890(param_1,0x7e,param_2,param_7,param_8);
  if (pauVar3 == (undefined1 (*) [16])0x0) {
    FUN_1400509d0(lVar1,param_3);
    if (param_6 != (undefined8 *)0x0) {
      FUN_140055b60(lVar1,param_6);
    }
  }
  else {
    if (*(byte *)((longlong)param_1 + 0x10c) < 2) {
      puVar4 = (undefined8 *)FUN_14007ee00(lVar1,(undefined1 *)param_4,1);
    }
    else {
      puVar4 = param_4;
      param_4 = (undefined8 *)0x0;
    }
    *(undefined8 **)pauVar3[1] = puVar4;
    *(ulonglong **)(pauVar3[3] + 8) = param_3;
    *(undefined8 **)pauVar3[4] = param_6;
    (*pauVar3)[1] = param_5;
    if (((param_6 != (undefined8 *)0x0) && (piVar2 = (int *)*param_6, piVar2 != (int *)0x0)) &&
       (0 < (longlong)*piVar2)) {
      lVar5 = 0;
      do {
        if ((*(byte *)((longlong)piVar2 + lVar5 + 0x1c) & 0x20) != 0) {
          FUN_1400117e0(param_1);
          break;
        }
        lVar5 = lVar5 + 0x20;
      } while ((longlong)*piVar2 * 0x20 != lVar5);
    }
  }
  if (param_4 != (undefined8 *)0x0) {
    FUN_140050200(lVar1,param_4,1);
  }
  return pauVar3;
}

