
long find_pair(int *param_1,ulong param_2,long param_3)

{
  ulong uVar1;
  int *piVar2;
  long lVar3;
  ulong uVar4;
  long lVar5;
  int *piVar6;
  long lVar7;
  ulong uVar8;
  long lVar9;
  
  gp = &__global_pointer_;
  uVar8 = 0;
  lVar5 = -1;
  lVar7 = 1;
  uVar1 = param_2;
  piVar6 = param_1;
  do {
    piVar6 = piVar6 + 1;
    uVar1 = uVar1 - 1;
    if (uVar8 == (-(ulong)(0 < (long)param_2) & param_2)) {
      gp = &__global_pointer_;
      return lVar5;
    }
    if ((long)((int)uVar8 + 1) < (long)param_2) {
      piVar2 = piVar6;
      uVar4 = uVar1;
      lVar9 = lVar7;
      do {
        lVar3 = (long)(*piVar2 + param_1[uVar8]);
        if (1000 < lVar3) break;
        if ((param_1[uVar8] != *piVar2) && (lVar3 == param_3)) {
          lVar5 = lVar9;
          break;
        }
        lVar9 = (long)((int)lVar9 + 1);
        uVar4 = (ulong)((int)uVar4 + -1);
        piVar2 = piVar2 + 1;
      } while (uVar4 != 0);
    }
    uVar8 = uVar8 + 1;
    lVar7 = (long)((int)lVar7 + 0x11);
    if (-1 < lVar5) {
      return lVar5;
    }
  } while( true );
}

