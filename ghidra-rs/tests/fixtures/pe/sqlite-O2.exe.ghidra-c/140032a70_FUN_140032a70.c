
int FUN_140032a70(longlong param_1,int param_2,int param_3)

{
  longlong *plVar1;
  int *piVar2;
  int iVar3;
  code *pcVar4;
  longlong lVar5;
  
  if (*(longlong *)(param_1 + 0x240) == 0) {
LAB_140032b3a:
    iVar3 = 0;
  }
  else {
    lVar5 = 0;
    do {
      if (*(int *)(param_1 + 0x21c) <= lVar5) goto LAB_140032b3a;
      plVar1 = *(longlong **)(*(longlong *)(param_1 + 0x240) + lVar5 * 8);
      iVar3 = 0;
      if ((plVar1[2] != 0) && (piVar2 = *(int **)plVar1[1], 1 < *piVar2)) {
        *(int *)(plVar1 + 3) = (int)plVar1[3] + 1;
        if (param_2 == 2) {
          pcVar4 = *(code **)(piVar2 + 0x2c);
        }
        else if (param_2 == 0) {
          pcVar4 = *(code **)(piVar2 + 0x28);
          *(int *)(plVar1 + 4) = param_3 + 1;
        }
        else {
          pcVar4 = *(code **)(piVar2 + 0x2a);
        }
        iVar3 = 0;
        if ((pcVar4 != (code *)0x0) && (param_3 < (int)plVar1[4])) {
          iVar3 = (*pcVar4)(plVar1[2],param_3);
        }
        FUN_140030100(plVar1);
      }
      lVar5 = lVar5 + 1;
    } while (iVar3 == 0);
  }
  return iVar3;
}

