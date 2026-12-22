
int sqlite3VtabSavepoint(long param_1,int param_2,int param_3)

{
  long lVar1;
  int *piVar2;
  int iVar3;
  code *pcVar4;
  long lVar5;
  
  lVar5 = 0;
  if (*(long *)(param_1 + 0x238) != 0) {
    for (; (int)lVar5 < *(int *)(param_1 + 0x214); lVar5 = lVar5 + 1) {
      while( true ) {
        lVar1 = *(long *)(*(long *)(param_1 + 0x238) + lVar5 * 8);
        if ((*(long *)(lVar1 + 0x10) == 0) ||
           (piVar2 = (int *)**(undefined8 **)(lVar1 + 8), *piVar2 < 2)) goto LAB_0040f880;
        *(int *)(lVar1 + 0x18) = *(int *)(lVar1 + 0x18) + 1;
        if (param_2 == 0) break;
        pcVar4 = *(code **)(piVar2 + 0x2c);
        if (param_2 != 2) {
          pcVar4 = *(code **)(piVar2 + 0x2a);
        }
        if ((pcVar4 != (code *)0x0) && (param_3 < *(int *)(lVar1 + 0x20))) goto LAB_0040f858;
LAB_0040f80d:
        lVar5 = lVar5 + 1;
        sqlite3VtabUnlock(lVar1);
        if (*(int *)(param_1 + 0x214) <= (int)lVar5) {
          return 0;
        }
      }
      pcVar4 = *(code **)(piVar2 + 0x28);
      *(int *)(lVar1 + 0x20) = param_3 + 1;
      if (pcVar4 == (code *)0x0) goto LAB_0040f80d;
LAB_0040f858:
      iVar3 = (*pcVar4)(*(long *)(lVar1 + 0x10),param_3);
      sqlite3VtabUnlock(lVar1);
      if (iVar3 != 0) {
        return iVar3;
      }
LAB_0040f880:
    }
  }
  return 0;
}

