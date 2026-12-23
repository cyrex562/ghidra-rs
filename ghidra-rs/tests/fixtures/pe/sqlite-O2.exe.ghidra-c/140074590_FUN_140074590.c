
void FUN_140074590(ulonglong *param_1,longlong param_2)

{
  longlong *plVar1;
  longlong lVar2;
  longlong lVar3;
  int *piVar4;
  
  plVar1 = (longlong *)param_1[2];
  piVar4 = FUN_140074710(param_1,param_2);
  if (piVar4 != (int *)0x0) {
    if (*(char *)(*plVar1 + 99) == '\0') {
      lVar2 = plVar1[0x12];
      lVar3 = plVar1[0x13];
      *(undefined1 *)(lVar2 + -0x17 + (longlong)(int)lVar3 * 0x18) = 0xf7;
      *(int **)(lVar2 + -8 + (longlong)(int)lVar3 * 0x18) = piVar4;
    }
    else if (*(longlong *)(*plVar1 + 0x300) == 0) {
      FUN_14002fee0(piVar4);
      return;
    }
  }
  return;
}

