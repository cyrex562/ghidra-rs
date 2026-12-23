
longlong FUN_14000e330(longlong param_1,uint param_2)

{
  longlong *plVar1;
  undefined1 (*pauVar2) [16];
  
  plVar1 = *(longlong **)(param_1 + 0x10);
  if ((int)param_2 < 1) {
    if ((*(byte *)((longlong)plVar1 + 9) & 0x24) == 0) {
      *(undefined2 *)(plVar1 + 1) = 1;
    }
    else {
      FUN_140032c20(plVar1);
    }
    plVar1[2] = 0;
  }
  else {
    if ((int)plVar1[4] < (int)param_2) {
      FUN_140032d90(plVar1,param_2,0);
      pauVar2 = (undefined1 (*) [16])plVar1[2];
    }
    else {
      pauVar2 = (undefined1 (*) [16])plVar1[3];
      plVar1[2] = (longlong)pauVar2;
    }
    *(undefined2 *)(plVar1 + 1) = 0x2000;
    *plVar1 = *(longlong *)(param_1 + 8);
    if (pauVar2 != (undefined1 (*) [16])0x0) {
      FUN_1400d1de0(pauVar2,0,(ulonglong)param_2);
      return plVar1[2];
    }
  }
  return 0;
}

