
undefined8 sqlite3ExprListCompare(int *param_1,int *param_2,undefined4 param_3)

{
  long lVar1;
  long lVar2;
  undefined8 uVar3;
  long lVar4;
  int iVar5;
  
  if (param_1 != (int *)0x0 || param_2 != (int *)0x0) {
    if (((param_1 == (int *)0x0) || (param_2 == (int *)0x0)) || (*param_1 != *param_2)) {
      return 1;
    }
    if (0 < *param_1) {
      iVar5 = 0;
      lVar4 = 0;
      do {
        if (*(char *)((long)param_1 + lVar4 + 0x18) != *(char *)((long)param_2 + lVar4 + 0x18)) {
          return 1;
        }
        lVar1 = *(long *)((long)param_1 + lVar4 + 8);
        lVar2 = *(long *)((long)param_2 + lVar4 + 8);
        if ((lVar1 == 0) || (lVar2 == 0)) {
          if (lVar1 != lVar2) {
            return 2;
          }
        }
        else {
          uVar3 = sqlite3ExprCompare_part_0(0,lVar1,lVar2,param_3);
          if ((int)uVar3 != 0) {
            return uVar3;
          }
        }
        iVar5 = iVar5 + 1;
        lVar4 = lVar4 + 0x18;
      } while (iVar5 < *param_1);
      return 0;
    }
  }
  return 0;
}

