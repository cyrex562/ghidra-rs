
char * __cdecl FUN_00402100(int param_1)

{
  char *pcVar1;
  char cVar2;
  int iVar3;
  int *piVar4;
  int iVar5;
  int *piVar6;
  int iVar7;
  char *pcVar8;
  
  piVar4 = (int *)FUN_004025e0(0x18);
  if (piVar4 == (int *)0x0) {
    piVar4 = (int *)0x0;
  }
  else {
    piVar4[1] = (int)"gadget";
    piVar4[3] = 0;
    *piVar4 = (int)Widget::vftable;
    piVar4[2] = (int)Widget::vftable;
    piVar4[4] = param_1;
    piVar4[5] = param_1 * 7;
  }
  piVar6 = piVar4 + 2;
  if (piVar4 == (int *)0x0) {
    piVar6 = (int *)0x0;
  }
  if (*(code **)(*piVar4 + 4) == FUN_00401c80) {
    if (piVar4[4] < 1) {
      pcVar8 = "dead";
    }
    else {
      pcVar8 = (char *)piVar4[1];
    }
  }
  else {
    pcVar8 = (char *)(**(code **)(*piVar4 + 4))();
  }
  pcVar1 = pcVar8 + 1;
  do {
    cVar2 = *pcVar8;
    pcVar8 = pcVar8 + 1;
  } while (cVar2 != '\0');
  if (*(code **)(*piVar6 + 4) == FUN_00401800) {
    iVar7 = piVar6[1] + 2 + piVar6[2];
    piVar6[1] = iVar7;
  }
  else {
    iVar7 = (**(code **)(*piVar6 + 4))(2);
  }
  if (*(code **)(*piVar6 + 4) == FUN_00401800) {
    iVar5 = piVar6[1] + 3 + piVar6[2];
    piVar6[1] = iVar5;
  }
  else {
    iVar5 = (**(code **)(*piVar6 + 4))(3);
  }
  iVar3 = piVar4[5];
  (**(code **)*piVar6)(1);
  return pcVar8 + ((iVar3 + iVar5 + iVar7) - (int)pcVar1);
}

