
longlong * FUN_1400264c0(longlong param_1,undefined8 param_2)

{
  int *piVar1;
  longlong *plVar2;
  longlong *plVar3;
  
  plVar3 = (longlong *)0x0;
  plVar2 = (longlong *)
           (*DAT_14011cb08)(*(undefined8 *)(*(longlong *)(param_1 + 0x118) + 0x40),param_2,0);
  if (plVar2 != (longlong *)0x0) {
    plVar3 = (longlong *)plVar2[1];
    if (*plVar3 == 0) {
      plVar3 = (longlong *)FUN_140026530(*(longlong *)(param_1 + 0x118),(int)param_2,plVar2);
      return plVar3;
    }
    piVar1 = (int *)(*(longlong *)(param_1 + 0x118) + 0x18);
    *piVar1 = *piVar1 + 1;
    *(short *)((longlong)plVar3 + 0x36) = *(short *)((longlong)plVar3 + 0x36) + 1;
  }
  return plVar3;
}

