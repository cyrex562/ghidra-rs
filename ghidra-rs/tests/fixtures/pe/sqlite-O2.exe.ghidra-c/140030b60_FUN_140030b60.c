
undefined4 FUN_140030b60(longlong *param_1)

{
  longlong lVar1;
  longlong lVar2;
  longlong *plVar3;
  
  lVar1 = *param_1;
  lVar2 = param_1[7];
  if (param_1[0x16] == 0) {
    plVar3 = *(longlong **)(lVar1 + 400);
    if (plVar3 != (longlong *)0x0) {
      if ((*(byte *)((longlong)plVar3 + 9) & 0x24) == 0) {
        *(undefined2 *)(plVar3 + 1) = 1;
      }
      else {
        FUN_140032c20(plVar3);
      }
    }
    goto LAB_140030c13;
  }
  *(char *)(lVar1 + 100) = *(char *)(lVar1 + 100) + '\x01';
  if (DAT_14011ea70 != (code *)0x0) {
    (*DAT_14011ea70)();
  }
  plVar3 = *(longlong **)(lVar1 + 400);
  if (plVar3 == (longlong *)0x0) {
    plVar3 = FUN_14001cfd0(lVar1,0x38);
    if (plVar3 != (longlong *)0x0) {
      *plVar3 = 0;
      plVar3[1] = 0;
      plVar3[4] = 0;
      plVar3[5] = 0;
      plVar3[2] = 0;
      plVar3[3] = 0;
      plVar3[6] = 0;
      *(undefined2 *)(plVar3 + 1) = 1;
      plVar3[5] = lVar1;
      *(longlong **)(lVar1 + 400) = plVar3;
      goto LAB_140030be2;
    }
    *(undefined8 *)(lVar1 + 400) = 0;
  }
  else {
LAB_140030be2:
    FUN_14000d980(plVar3,(undefined8 *)param_1[0x16],-1,'\x01',(undefined *)0xffffffffffffffff);
  }
  if (DAT_14011ea78 != (code *)0x0) {
    (*DAT_14011ea78)();
  }
  *(char *)(lVar1 + 100) = *(char *)(lVar1 + 100) + -1;
LAB_140030c13:
  *(int *)(lVar1 + 0x50) = (int)lVar2;
  return (int)lVar2;
}

