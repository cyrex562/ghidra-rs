
int __cdecl find_pair(int *param_1,int param_2,int param_3)

{
  int iVar1;
  int iVar2;
  longlong lVar3;
  ulonglong uVar4;
  int iVar5;
  ulonglong uVar6;
  int *piVar7;
  int iVar8;
  
  uVar6 = 0;
  if (0 < param_2) {
    uVar6 = (ulonglong)(uint)param_2;
  }
  iVar2 = -1;
  iVar5 = -1;
  uVar4 = 0;
  piVar7 = param_1;
  iVar8 = param_2;
  do {
    iVar8 = iVar8 + -1;
    piVar7 = piVar7 + 1;
    if (uVar4 == uVar6) {
      return iVar2;
    }
    if ((int)(uVar4 + 1) < param_2) {
      lVar3 = 0;
      do {
        iVar1 = piVar7[lVar3] + param_1[uVar4];
        if (1000 < iVar1) break;
        if (iVar1 == param_3 && param_1[uVar4] != piVar7[lVar3]) {
          iVar2 = (int)lVar3 - iVar5;
          break;
        }
        lVar3 = lVar3 + 1;
      } while (iVar8 != (int)lVar3);
    }
    iVar5 = iVar5 + -0x11;
    uVar4 = uVar4 + 1;
    if (-1 < iVar2) {
      return iVar2;
    }
  } while( true );
}

