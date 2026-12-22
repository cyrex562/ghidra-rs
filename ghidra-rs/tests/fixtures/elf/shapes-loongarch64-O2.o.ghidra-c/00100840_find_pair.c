
long find_pair(int *param_1,ulong param_2,long param_3)

{
  long lVar1;
  int *piVar2;
  ulong uVar3;
  long lVar4;
  ulong uVar5;
  ulong uVar6;
  long lVar7;
  int *piVar8;
  long lVar9;
  
  lVar1 = -1;
  lVar4 = 1;
  uVar5 = 0;
  piVar2 = param_1;
  uVar3 = param_2;
  do {
    uVar3 = uVar3 - 1;
    piVar2 = piVar2 + 1;
    if (uVar5 == (param_2 & ~((long)param_2 >> 0x1f))) {
      return lVar1;
    }
    if ((long)(int)(uVar5 + 1) < (long)param_2) {
      uVar6 = uVar3;
      lVar7 = lVar4;
      piVar8 = piVar2;
      do {
        lVar9 = (long)(*piVar8 + param_1[uVar5]);
        if (1000 < lVar9) break;
        if ((param_1[uVar5] != *piVar8) && (lVar9 == param_3)) {
          lVar1 = lVar7;
          break;
        }
        lVar7 = (long)((int)lVar7 + 1);
        uVar6 = (ulong)((int)uVar6 + -1);
        piVar8 = piVar8 + 1;
      } while (uVar6 != 0);
    }
    lVar4 = (long)((int)lVar4 + 0x11);
    uVar5 = uVar5 + 1;
    if (-1 < lVar1) {
      return lVar1;
    }
  } while( true );
}

