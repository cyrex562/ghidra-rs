
int sum_all(uint param_1)

{
  int iVar1;
  int *piVar2;
  uint uVar3;
  int iVar4;
  int *piVar5;
  int *piVar6;
  uint uVar7;
  undefined8 uVar8;
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  int local_18;
  int local_c [3];
  
  piVar5 = local_c;
  if ((int)param_1 < 1) {
    return 0;
  }
  uVar7 = 0;
  if (7 < param_1) {
    piVar2 = piVar5 + param_1;
    piVar6 = piVar2;
    if (&local_18 < piVar2) {
      piVar6 = local_c + -2;
    }
    if (&local_18 >= piVar2 || piVar6 <= piVar5) {
      uVar7 = param_1 & 0x7ffffffc;
      auVar9 = (undefined1  [16])0x0;
      piVar6 = piVar5 + uVar7;
      uVar3 = uVar7;
      do {
        auVar10._8_8_ = CONCAT44(piVar5,piVar5);
        auVar10._0_8_ = CONCAT44(piVar5,piVar5);
        piVar5 = piVar5 + 4;
        auVar10 = VectorAdd(auVar10,ZEXT816(0xc00000000) << 0x40,4);
        uVar3 = uVar3 - 4;
        auVar9 = VectorAdd(*auVar10._0_4_,auVar9,4);
      } while (uVar3 != 0);
      uVar8 = VectorAdd(auVar9._0_8_,auVar9._8_8_,4);
      iVar4 = (int)uVar8 + (int)((ulonglong)uVar8 >> 0x20);
      piVar5 = piVar6;
      if (param_1 == uVar7) {
        return iVar4;
      }
      goto LAB_00021008;
    }
  }
  iVar4 = 0;
LAB_00021008:
  iVar1 = param_1 - uVar7;
  do {
    iVar1 = iVar1 + -1;
    iVar4 = *piVar5 + iVar4;
    piVar5 = piVar5 + 1;
  } while (iVar1 != 0);
  return iVar4;
}

