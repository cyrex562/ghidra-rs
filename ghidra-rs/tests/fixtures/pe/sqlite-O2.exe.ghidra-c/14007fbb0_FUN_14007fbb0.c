
void FUN_14007fbb0(longlong param_1,longlong param_2)

{
  longlong *plVar1;
  int *piVar2;
  int *piVar3;
  char cVar4;
  undefined8 uVar5;
  undefined7 extraout_var;
  longlong lVar6;
  longlong lVar7;
  
  if (param_1 != 0) {
    plVar1 = (longlong *)(param_1 + 0x70);
    if (*(longlong *)(param_1 + 0x70) == 0) {
      *(undefined8 *)(param_2 + 0x40) = 0;
    }
    else {
      uVar5 = FUN_14007cc00(0,*(longlong *)(param_1 + 0x70),param_2,0);
      if ((int)uVar5 != 0) {
        piVar2 = *(int **)(param_2 + 0x10);
        piVar3 = *(int **)(*plVar1 + 0x10);
        if (piVar2 == (int *)0x0 && piVar3 == (int *)0x0) {
          return;
        }
        if (((piVar2 != (int *)0x0) && (piVar3 != (int *)0x0)) && (*piVar2 == *piVar3)) {
          if (*piVar2 < 1) {
            return;
          }
          lVar6 = 0x18;
          lVar7 = 0;
          while ((*(char *)((longlong)piVar2 + lVar6) == *(char *)((longlong)piVar3 + lVar6) &&
                 (cVar4 = FUN_14007c680((longlong *)0x0,*(byte **)((longlong)piVar2 + lVar6 + -0x10)
                                        ,*(byte **)((longlong)piVar3 + lVar6 + -0x10),0xffffffff),
                 (int)CONCAT71(extraout_var,cVar4) == 0))) {
            lVar7 = lVar7 + 1;
            lVar6 = lVar6 + 0x20;
            if (*piVar2 <= lVar7) {
              return;
            }
          }
        }
        *(byte *)(param_1 + 7) = *(byte *)(param_1 + 7) | 2;
        return;
      }
      lVar6 = *plVar1;
      *(longlong *)(param_2 + 0x40) = lVar6;
      if (lVar6 != 0) {
        *(longlong *)(lVar6 + 0x38) = param_2 + 0x40;
      }
    }
    *plVar1 = param_2;
    *(longlong **)(param_2 + 0x38) = plVar1;
  }
  return;
}

